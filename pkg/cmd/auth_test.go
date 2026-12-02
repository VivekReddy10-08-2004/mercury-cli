package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MercuryTechnologies/mercury-cli/internal/auth"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
	"github.com/zalando/go-keyring"
)

type revokeRoundTripFunc func(*http.Request) (*http.Response, error)

func (f revokeRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestHandleLogout_ReportsRevocationFailureAndClearsCredentials(t *testing.T) {
	setupLogoutTest(t, http.StatusServiceUnavailable, "unavailable")

	stderr := captureStderr(t, func() {
		require.NoError(t, handleLogout(context.Background(), &cli.Command{}))
	})

	require.Contains(t, stderr, "Warning: could not revoke the session on Mercury (revoke returned 503: unavailable). The server session may still be usable until the refresh token expires.\n")
	loaded, _, err := auth.LoadToken("production")
	require.NoError(t, err)
	require.Nil(t, loaded)
}

func TestHandleLogout_ReportsSuccessfulRevocation(t *testing.T) {
	setupLogoutTest(t, http.StatusOK, "")

	stderr := captureStderr(t, func() {
		require.NoError(t, handleLogout(context.Background(), &cli.Command{}))
	})

	require.Contains(t, stderr, "Revocation requested.\n")
	require.Contains(t, stderr, "Logged out (production credentials). Local credentials were deleted.\n")
	require.NotContains(t, strings.ToLower(stderr), "revoked")
}

func TestHandleLogout_ReportsPendingKeyringCleanup(t *testing.T) {
	setupLogoutTest(t, http.StatusOK, "")
	// A suspended keyring makes logout retire the key without deleting it.
	statePath := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "mercury", "keyring-state.json")
	suspendedUntil := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	require.NoError(t, os.WriteFile(statePath, []byte(`{"version":1,"keys":{"production":{"gen":0}},"consecutive_timeouts":3,"suspended_until":"`+suspendedUntil+`"}`), 0600))

	stderr := captureStderr(t, func() {
		require.NoError(t, handleLogout(context.Background(), &cli.Command{}))
	})

	require.Contains(t, stderr, "Logged out (production credentials), but cleanup of 1 keyring entries is still pending; they may still hold the token until a later command deletes them.\n")
	require.NotContains(t, stderr, "Local credentials were deleted")
}

func TestHandleLogout_KeyringDeleteErrorFails(t *testing.T) {
	setupLogoutTest(t, http.StatusOK, "")
	keyring.MockInitWithError(errors.New("keyring locked"))

	var err error
	stderr := captureStderr(t, func() {
		err = handleLogout(context.Background(), &cli.Command{})
	})

	require.EqualError(t, err, "logout failed (production credentials): clearing keyring credentials: keyring locked. Logout did not complete; retry it")
	require.NotContains(t, stderr, "Local credentials were deleted")
}

func TestPrintSaveWarning_ExactOutcomes(t *testing.T) {
	path := "/tmp/credentials.json"

	fallback := captureStderr(t, func() {
		printSaveWarning("production", auth.SaveResult{FellBack: true, FallbackPath: path})
	})
	require.Equal(t, "Warning: keyring unavailable; saved production credentials in plaintext to /tmp/credentials.json.\n", fallback)

	remains := captureStderr(t, func() {
		printSaveWarning("sandbox", auth.SaveResult{PlaintextRemains: true, FallbackPath: path})
	})
	require.Equal(t, "Warning: saved sandbox credentials to the keyring, but an older plaintext copy remains in /tmp/credentials.json.\n", remains)

	suspendedUntil := time.Date(2026, 12, 1, 21, 0, 0, 0, time.Local)
	suspended := captureStderr(t, func() {
		printSaveWarning("production", auth.SaveResult{
			FellBack:            true,
			FallbackPath:        path,
			KeyringSuspended:    true,
			SuspendedUntil:      suspendedUntil,
			ConsecutiveTimeouts: 3,
		})
	})
	require.Equal(t, fmt.Sprintf("Warning: keyring timed out 3 times; not retrying the keyring until %s. Credentials are being saved in plaintext to /tmp/credentials.json.\n", suspendedUntil.Local().Format(time.RFC3339)), suspended)

	quiet := captureStderr(t, func() {
		printSaveWarning("production", auth.SaveResult{Kind: auth.StorageKeyring})
	})
	require.Empty(t, quiet)
}

func TestPrintEnvironmentStatus_ShowsStorageCopies(t *testing.T) {
	tokens := &auth.TokenSet{}
	path := "/tmp/credentials.json"

	fileOutput := captureStderr(t, func() {
		printEnvironmentStatus("Production", tokens, auth.StorageStatus{InUse: auth.StorageFile, PlaintextCopy: true, Path: path})
	})
	require.Contains(t, fileOutput, "plaintext file")
	require.Contains(t, fileOutput, path)

	dualOutput := captureStderr(t, func() {
		printEnvironmentStatus("Production", tokens, auth.StorageStatus{InUse: auth.StorageKeyring, PlaintextCopy: true, Path: path})
	})
	require.Contains(t, dualOutput, "keyring")
	require.Contains(t, dualOutput, "+ plaintext copy in "+path)

	pendingOutput := captureStderr(t, func() {
		printEnvironmentStatus("Production", tokens, auth.StorageStatus{PendingKeys: 2})
	})
	require.Contains(t, pendingOutput, "2 retired keyring entries may still hold older tokens.")
}

func TestFormatLogoutClearError_PlaintextEntry(t *testing.T) {
	err := formatLogoutClearError("production", &auth.PlaintextCredentialDeleteError{
		Path: "/tmp/credentials.json",
		Err:  fmt.Errorf("read-only filesystem"),
	})

	require.EqualError(t, err, "Logout failed (production credentials): could not delete the plaintext credential entry from /tmp/credentials.json. Logout did not complete; retry it")
	require.NotContains(t, err.Error(), "Local credentials were deleted")
}

func setupLogoutTest(t *testing.T, status int, body string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	keyring.MockInit()

	_, err := auth.SaveToken("production", &auth.TokenSet{
		AccessToken:  "access-token",
		RefreshToken: "refresh-token",
		TokenType:    "Bearer",
	}, auth.SaveOptions{})
	require.NoError(t, err)

	previousTransport := http.DefaultClient.Transport
	http.DefaultClient.Transport = revokeRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		require.Equal(t, auth.ProductionRevokeURL, req.URL.String())
		return &http.Response{
			StatusCode: status,
			Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	})
	t.Cleanup(func() { http.DefaultClient.Transport = previousTransport })
}

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()

	r, w, err := os.Pipe()
	require.NoError(t, err)

	previous := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = previous }()

	done := make(chan string, 1)
	go func() {
		var output bytes.Buffer
		_, _ = io.Copy(&output, r)
		done <- output.String()
	}()

	fn()
	require.NoError(t, w.Close())
	return <-done
}
