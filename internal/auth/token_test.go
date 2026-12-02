package auth

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestGetToken_SaveFailureWarnsOnStderr(t *testing.T) {
	tempDir := setupIsolatedStorage(t)
	tokens := sampleTokens()
	tokens.Expiry = time.Now().Add(-time.Minute)
	seedFallbackFile(t, tempDir, credentialsFile{"production": tokens})
	keyring.MockInitWithError(errors.New("keyring unavailable"))

	failPath := false
	path := filepath.Join(tempDir, "credentials.json")
	previousPathFunc := credentialsPathFunc
	credentialsPathFunc = func() (string, error) {
		if failPath {
			return "", errors.New("credentials path unavailable")
		}
		return path, nil
	}
	t.Cleanup(func() { credentialsPathFunc = previousPathFunc })

	previousTransport := http.DefaultClient.Transport
	http.DefaultClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		failPath = true
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body: io.NopCloser(strings.NewReader(`{
				"access_token": "new-access-token",
				"refresh_token": "new-refresh-token",
				"token_type": "Bearer",
				"expires_in": 3600
			}`)),
		}, nil
	})
	t.Cleanup(func() { http.DefaultClient.Transport = previousTransport })

	var stderrOutput bytes.Buffer
	previousStderr := stderr
	stderr = &stderrOutput
	t.Cleanup(func() { stderr = previousStderr })

	stdout := captureStdout(t, func() {
		accessToken, err := GetToken("production")
		require.NoError(t, err)
		require.Equal(t, "new-access-token", accessToken)
	})

	require.Empty(t, stdout)
	require.Contains(t, stderrOutput.String(), "Warning: could not save refreshed credentials: locating credential store: credentials path unavailable")
}

func TestGetToken_FallbackSaveWarnsOnceOnStderr(t *testing.T) {
	tempDir := setupIsolatedStorage(t)
	tokens := sampleTokens()
	tokens.Expiry = time.Now().Add(-time.Minute)
	seedFallbackFile(t, tempDir, credentialsFile{"production": tokens})
	keyring.MockInitWithError(errors.New("keyring unavailable"))

	previousTransport := http.DefaultClient.Transport
	http.DefaultClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body: io.NopCloser(strings.NewReader(`{
				"access_token": "new-access-token",
				"refresh_token": "new-refresh-token",
				"token_type": "Bearer",
				"expires_in": 3600
			}`)),
		}, nil
	})
	t.Cleanup(func() { http.DefaultClient.Transport = previousTransport })

	var stderrOutput bytes.Buffer
	previousStderr := stderr
	stderr = &stderrOutput
	t.Cleanup(func() { stderr = previousStderr })

	stdout := captureStdout(t, func() {
		accessToken, err := GetToken("production")
		require.NoError(t, err)
		require.Equal(t, "new-access-token", accessToken)
	})

	require.Empty(t, stdout)
	require.Equal(t,
		"Warning: keyring unavailable; saved production credentials in plaintext to "+filepath.Join(tempDir, "credentials.json")+".\n",
		stderrOutput.String(),
	)
}

func TestGetToken_ParallelRefreshMakesOneRequest(t *testing.T) {
	tempDir := setupIsolatedStorage(t)
	keyring.MockInitWithError(errors.New("keyring unavailable"))
	expired := sampleTokens()
	expired.Expiry = time.Now().Add(-time.Minute)
	seedFallbackFile(t, tempDir, credentialsFile{"production": expired})

	var requests atomic.Int32
	previousTransport := http.DefaultClient.Transport
	http.DefaultClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		requests.Add(1)
		return tokenResponseForTest(http.StatusOK, "{\"access_token\":\"fresh-access\",\"refresh_token\":\"fresh-refresh\",\"token_type\":\"Bearer\",\"expires_in\":3600}"), nil
	})
	t.Cleanup(func() { http.DefaultClient.Transport = previousTransport })

	const callers = 8
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			token, err := GetToken("production")
			if err == nil && token != "fresh-access" {
				err = errors.New("did not receive refreshed access token")
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, int32(1), requests.Load())
}

func TestGetToken_InvalidGrantDoesNotClearNewerSession(t *testing.T) {
	setupIsolatedStorage(t)
	expired := sampleTokens()
	expired.Expiry = time.Now().Add(-time.Minute)
	_, err := SaveToken("production", expired, SaveOptions{})
	require.NoError(t, err)

	winner := sampleTokens()
	winner.AccessToken = "winner-access"
	winner.RefreshToken = "winner-refresh"

	previousTransport := http.DefaultClient.Transport
	http.DefaultClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		_, saveErr := SaveToken("production", winner, SaveOptions{})
		require.NoError(t, saveErr)
		return tokenResponseForTest(http.StatusBadRequest, "{\"error\":\"invalid_grant\"}"), nil
	})
	t.Cleanup(func() { http.DefaultClient.Transport = previousTransport })

	token, err := GetToken("production")
	require.NoError(t, err)
	require.Equal(t, "winner-access", token)

	stored, _, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, winner.RefreshToken, stored.RefreshToken)
}

func TestGetToken_CompareAndSwapRetriesNewerExpiredSession(t *testing.T) {
	setupIsolatedStorage(t)
	first := sampleTokens()
	first.Expiry = time.Now().Add(-time.Minute)
	_, err := SaveToken("production", first, SaveOptions{})
	require.NoError(t, err)

	newer := sampleTokens()
	newer.AccessToken = "newer-expired-access"
	newer.RefreshToken = "newer-refresh"
	newer.Expiry = time.Now().Add(-time.Minute)

	var requests atomic.Int32
	previousTransport := http.DefaultClient.Transport
	http.DefaultClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		form, parseErr := io.ReadAll(req.Body)
		require.NoError(t, parseErr)
		values, parseErr := url.ParseQuery(string(form))
		require.NoError(t, parseErr)

		switch requests.Add(1) {
		case 1:
			require.Equal(t, first.RefreshToken, values.Get("refresh_token"))
			_, saveErr := SaveToken("production", newer, SaveOptions{})
			require.NoError(t, saveErr)
			return tokenResponseForTest(http.StatusOK, "{\"access_token\":\"discarded\",\"refresh_token\":\"discarded-refresh\",\"expires_in\":3600}"), nil
		case 2:
			require.Equal(t, newer.RefreshToken, values.Get("refresh_token"))
			return tokenResponseForTest(http.StatusOK, "{\"access_token\":\"final-access\",\"refresh_token\":\"final-refresh\",\"expires_in\":3600}"), nil
		default:
			return nil, errors.New("refresh attempted more than twice")
		}
	})
	t.Cleanup(func() { http.DefaultClient.Transport = previousTransport })

	token, err := GetToken("production")
	require.NoError(t, err)
	require.Equal(t, "final-access", token)
	require.Equal(t, int32(2), requests.Load())

	stored, _, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, "final-refresh", stored.RefreshToken)
}

func TestGetToken_RealInvalidGrantClearsUnchangedSession(t *testing.T) {
	setupIsolatedStorage(t)
	expired := sampleTokens()
	expired.Expiry = time.Now().Add(-time.Minute)
	_, err := SaveToken("production", expired, SaveOptions{})
	require.NoError(t, err)

	previousTransport := http.DefaultClient.Transport
	http.DefaultClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return tokenResponseForTest(http.StatusBadRequest, "{\"error\":\"invalid_grant\"}"), nil
	})
	t.Cleanup(func() { http.DefaultClient.Transport = previousTransport })

	_, err = GetToken("production")
	require.ErrorContains(t, err, "run 'mercury login'")
	stored, _, loadErr := LoadToken("production")
	require.NoError(t, loadErr)
	require.Nil(t, stored)
}

func TestGetToken_RefreshFailuresPreserveSession(t *testing.T) {
	tests := []struct {
		name      string
		transport roundTripFunc
		wantError string
	}{
		{
			name: "network",
			transport: func(*http.Request) (*http.Response, error) {
				return nil, errors.New("network unavailable")
			},
			wantError: "saved credentials were kept",
		},
		{
			name: "server error",
			transport: func(*http.Request) (*http.Response, error) {
				return tokenResponseForTest(http.StatusInternalServerError, "{\"error\":\"server_error\"}"), nil
			},
			wantError: "saved credentials were kept",
		},
		{
			name: "malformed response",
			transport: func(*http.Request) (*http.Response, error) {
				return tokenResponseForTest(http.StatusOK, "{"), nil
			},
			wantError: "saved credentials were kept",
		},
		{
			name: "client configuration",
			transport: func(*http.Request) (*http.Response, error) {
				return tokenResponseForTest(http.StatusBadRequest, "{\"error\":\"invalid_client\"}"), nil
			},
			wantError: "mercury upgrade",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			setupIsolatedStorage(t)
			expired := sampleTokens()
			expired.Expiry = time.Now().Add(-time.Minute)
			_, err := SaveToken("production", expired, SaveOptions{})
			require.NoError(t, err)

			previousTransport := http.DefaultClient.Transport
			http.DefaultClient.Transport = test.transport
			t.Cleanup(func() { http.DefaultClient.Transport = previousTransport })

			_, err = GetToken("production")
			require.ErrorContains(t, err, test.wantError)
			stored, _, loadErr := LoadToken("production")
			require.NoError(t, loadErr)
			require.Equal(t, expired.RefreshToken, stored.RefreshToken)
		})
	}
}

func TestGetToken_DoesNotRefreshWhileStoreLocked(t *testing.T) {
	setupIsolatedStorage(t)
	expired := sampleTokens()
	expired.Expiry = time.Now().Add(-time.Minute)
	_, err := SaveToken("production", expired, SaveOptions{})
	require.NoError(t, err)

	locker := &countingStoreLocker{}
	previousLocker := credentialStoreLocker
	credentialStoreLocker = locker
	t.Cleanup(func() { credentialStoreLocker = previousLocker })

	previousTransport := http.DefaultClient.Transport
	http.DefaultClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		locker.mu.Lock()
		locked := locker.locked
		locker.mu.Unlock()
		if locked {
			return nil, errors.New("network request made while store lock was held")
		}
		return tokenResponseForTest(http.StatusOK, "{\"access_token\":\"fresh-access\",\"refresh_token\":\"fresh-refresh\",\"token_type\":\"Bearer\",\"expires_in\":3600}"), nil
	})
	t.Cleanup(func() { http.DefaultClient.Transport = previousTransport })

	token, err := GetToken("production")
	require.NoError(t, err)
	require.Equal(t, "fresh-access", token)
	require.Equal(t, 1, locker.acquires)
}

func TestGetToken_ConcurrentProcessesRefreshOnce(t *testing.T) {
	if os.Getenv("MERCURY_REFRESH_HELPER") == "1" {
		keyring.MockInitWithError(errors.New("keyring unavailable"))
		target, err := url.Parse(os.Getenv("MERCURY_REFRESH_URL"))
		require.NoError(t, err)
		http.DefaultClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			clone := req.Clone(req.Context())
			clone.URL = target
			return http.DefaultTransport.RoundTrip(clone)
		})
		token, err := GetToken("production")
		require.NoError(t, err)
		require.Equal(t, "fresh-access", token)
		return
	}
	if runtime.GOOS == "windows" {
		t.Skip("helper environment uses XDG_CONFIG_HOME")
	}

	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"access_token\":\"fresh-access\",\"refresh_token\":\"fresh-refresh\",\"token_type\":\"Bearer\",\"expires_in\":3600}"))
	}))
	defer server.Close()

	configDir := t.TempDir()
	expired := sampleTokens()
	expired.Expiry = time.Now().Add(-time.Minute)
	seedFallbackFile(t, filepath.Join(configDir, "mercury"), credentialsFile{"production": expired})

	const processCount = 6
	errs := make(chan error, processCount)
	var wg sync.WaitGroup
	for i := 0; i < processCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestGetToken_ConcurrentProcessesRefreshOnce$")
			cmd.Env = append(os.Environ(),
				"MERCURY_REFRESH_HELPER=1",
				"MERCURY_REFRESH_URL="+server.URL,
				"XDG_CONFIG_HOME="+configDir,
			)
			if output, err := cmd.CombinedOutput(); err != nil {
				errs <- fmt.Errorf("%s: %w", output, err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, int32(1), requests.Load())
}

func tokenResponseForTest(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()

	r, w, err := os.Pipe()
	require.NoError(t, err)

	previous := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = previous }()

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
