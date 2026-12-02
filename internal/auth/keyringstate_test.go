package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"
)

func setupKeyringStateStorage(t *testing.T) string {
	t.Helper()
	dir := setupIsolatedStorage(t)
	previousSet := keyringSetCall
	previousGet := keyringGetCall
	previousDelete := keyringDeleteCall
	previousTimeout := keyringOperationTimeout
	previousNow := keyringStateNow
	previousRename := keyringStateRename
	keyringSetCall = keyring.Set
	keyringGetCall = keyring.Get
	keyringDeleteCall = keyring.Delete
	keyringOperationTimeout = 5 * time.Millisecond
	keyringStateNow = time.Now
	keyringStateRename = os.Rename
	t.Cleanup(func() {
		keyringSetCall = previousSet
		keyringGetCall = previousGet
		keyringDeleteCall = previousDelete
		keyringOperationTimeout = previousTimeout
		keyringStateNow = previousNow
		keyringStateRename = previousRename
	})
	return dir
}

func tokensNamed(name string) *TokenSet {
	tokens := sampleTokens()
	tokens.AccessToken = name
	return tokens
}

func TestDelayedKeyringSetCannotOverwriteNewGeneration(t *testing.T) {
	setupKeyringStateStorage(t)
	var mu sync.Mutex
	values := map[string]string{}
	release := make(chan struct{})
	finished := make(chan struct{})

	keyringSetCall = func(_, user, secret string) error {
		if user == "production" {
			<-release
			defer close(finished)
		}
		mu.Lock()
		values[user] = secret
		mu.Unlock()
		return nil
	}
	keyringGetCall = func(_, user string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		secret, ok := values[user]
		if !ok {
			return "", keyring.ErrNotFound
		}
		return secret, nil
	}
	keyringDeleteCall = func(_, user string) error {
		mu.Lock()
		delete(values, user)
		mu.Unlock()
		return nil
	}

	first, err := SaveToken("production", tokensNamed("old-delayed"), SaveOptions{})
	require.NoError(t, err)
	require.True(t, first.FellBack)

	second, err := SaveToken("production", tokensNamed("current"), SaveOptions{})
	require.NoError(t, err)
	require.Equal(t, StorageKeyring, second.Kind)
	close(release)
	<-finished

	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageKeyring, kind)
	require.Equal(t, "current", loaded.AccessToken)
	state, err := loadKeyringState()
	require.NoError(t, err)
	require.Equal(t, 1, state.Keys["production"].Generation)
	require.Contains(t, values, "production")
	require.Contains(t, values, "production#1")
}

func TestDelayedKeyringDeleteCannotDeleteLaterLogin(t *testing.T) {
	setupKeyringStateStorage(t)
	var mu sync.Mutex
	values := map[string]string{}
	keyringSetCall = func(_, user, secret string) error {
		mu.Lock()
		values[user] = secret
		mu.Unlock()
		return nil
	}
	keyringGetCall = func(_, user string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		secret, ok := values[user]
		if !ok {
			return "", keyring.ErrNotFound
		}
		return secret, nil
	}
	_, err := SaveToken("production", tokensNamed("old"), SaveOptions{})
	require.NoError(t, err)

	release := make(chan struct{})
	finished := make(chan struct{})
	var deletes atomic.Int32
	keyringDeleteCall = func(_, user string) error {
		if user == "production" && deletes.Add(1) == 1 {
			<-release
			mu.Lock()
			delete(values, user)
			mu.Unlock()
			close(finished)
			return nil
		}
		return errors.New("keyring still unavailable")
	}

	cleared, err := ClearToken("production")
	require.NoError(t, err)
	require.Equal(t, 1, cleared.PendingKeys)
	_, err = SaveToken("production", tokensNamed("new-login"), SaveOptions{})
	require.NoError(t, err)
	close(release)
	<-finished

	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageKeyring, kind)
	require.Equal(t, "new-login", loaded.AccessToken)
	state, err := loadKeyringState()
	require.NoError(t, err)
	require.Equal(t, 1, state.Keys["production"].Generation)
}

func TestKeyringSuspendsAfterThreeTimeoutsAndLoginCanProbe(t *testing.T) {
	setupKeyringStateStorage(t)
	fixedNow := time.Date(2026, 12, 1, 20, 0, 0, 0, time.UTC)
	keyringStateNow = func() time.Time { return fixedNow }
	var setCalls atomic.Int32
	var deleteCalls atomic.Int32
	var succeed atomic.Bool
	keyringSetCall = func(_, _, _ string) error {
		setCalls.Add(1)
		if succeed.Load() {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
		return nil
	}
	keyringDeleteCall = func(_, _ string) error {
		deleteCalls.Add(1)
		return nil
	}

	for _, key := range []string{"one", "two", "three"} {
		_, err := SaveToken(key, tokensNamed(key), SaveOptions{})
		require.NoError(t, err)
	}
	result, err := SaveToken("four", tokensNamed("four"), SaveOptions{})
	require.NoError(t, err)
	require.True(t, result.KeyringSuspended)
	require.Equal(t, int32(3), setCalls.Load(), "suspended save must not call the keyring")
	require.Equal(t, fixedNow.Add(time.Hour), result.SuspendedUntil)

	cleared, err := ClearToken("logout")
	require.NoError(t, err)
	require.Equal(t, 1, cleared.PendingKeys)

	succeed.Store(true)
	probe, err := SaveToken("probe", tokensNamed("probe"), SaveOptions{ProbeWhileSuspended: true})
	require.NoError(t, err)
	require.Equal(t, StorageKeyring, probe.Kind)
	require.Equal(t, int32(4), setCalls.Load())
	state, err := loadKeyringState()
	require.NoError(t, err)
	require.False(t, state.suspended())
	require.Zero(t, state.ConsecutiveTimeouts)
	require.Zero(t, deleteCalls.Load(), "suspended operations must not call Delete")
}

func TestIntentWriteFailureDoesNotCallKeyring(t *testing.T) {
	setupKeyringStateStorage(t)
	var calls atomic.Int32
	keyringSetCall = func(_, _, _ string) error {
		calls.Add(1)
		return nil
	}
	keyringStateRename = func(string, string) error { return errors.New("state disk full") }

	result, err := SaveToken("production", sampleTokens(), SaveOptions{})
	require.NoError(t, err)
	require.True(t, result.FellBack)
	require.Zero(t, calls.Load())
	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageFile, kind)
	require.NotNil(t, loaded)
}

func TestFailedRetirementLeavesPendingForNextTransaction(t *testing.T) {
	setupKeyringStateStorage(t)
	keyringSetCall = func(_, _, _ string) error {
		time.Sleep(20 * time.Millisecond)
		return nil
	}
	keyringDeleteCall = func(_, _ string) error { return errors.New("delete unavailable") }
	var renames atomic.Int32
	keyringStateRename = func(oldPath, newPath string) error {
		if renames.Add(1) == 2 {
			return errors.New("retirement disk full")
		}
		return os.Rename(oldPath, newPath)
	}

	_, err := SaveToken("production", sampleTokens(), SaveOptions{})
	require.ErrorContains(t, err, "retiring timed-out keyring key")
	state, err := loadKeyringState()
	require.NoError(t, err)
	require.Equal(t, "production", state.Keys["production"].Pending)

	keyringStateRename = os.Rename
	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageFile, kind)
	require.NotNil(t, loaded)
	state, err = loadKeyringState()
	require.NoError(t, err)
	require.Equal(t, 1, state.Keys["production"].Generation)
	require.Empty(t, state.Keys["production"].Pending)
	require.Contains(t, state.Keys["production"].Retired, "production")
}

func TestKeyringStateRejectsUnsafeFiles(t *testing.T) {
	dir := setupKeyringStateStorage(t)
	path := filepath.Join(dir, "keyring-state.json")
	cases := map[string]string{
		"missing version":   `{"keys":{}}`,
		"unknown field":     `{"version":1,"keys":{},"secret":"no"}`,
		"invalid retired":   `{"version":1,"keys":{"production":{"gen":1,"retired":["production#1"]}}}`,
		"trailing document": `{"version":1,"keys":{}} {}`,
	}
	for name, contents := range cases {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(path, []byte(contents), 0600))
			_, _, err := LoadToken("production")
			require.Error(t, err)
			require.Contains(t, err.Error(), path)
		})
	}
}

func TestKeyringStateIsAtomicAndPrivate(t *testing.T) {
	dir := setupKeyringStateStorage(t)
	_, err := SaveToken("production", sampleTokens(), SaveOptions{})
	require.NoError(t, err)
	path := filepath.Join(dir, "keyring-state.json")
	original, err := os.ReadFile(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	}

	state, err := loadKeyringState()
	require.NoError(t, err)
	state.retireCurrent("production")
	keyringStateRename = func(string, string) error { return errors.New("rename failed") }
	require.ErrorContains(t, saveKeyringState(state), "rename failed")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, original, after)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(after, &decoded))
}

func TestKeyringSuspensionPersistsAcrossProcesses(t *testing.T) {
	if os.Getenv("MERCURY_KEYRING_STATE_HELPER") == "1" {
		keyring.MockInit()
		keyringOperationTimeout = 2 * time.Millisecond
		if os.Getenv("MERCURY_EXPECT_SUSPENDED") == "1" {
			keyringSetCall = func(string, string, string) error {
				panic("suspended save called the keyring")
			}
		} else {
			keyringSetCall = func(string, string, string) error {
				time.Sleep(20 * time.Millisecond)
				return nil
			}
		}
		_, err := SaveToken(os.Getenv("MERCURY_STORE_KEY"), sampleTokens(), SaveOptions{})
		require.NoError(t, err)
		return
	}
	if runtime.GOOS == "windows" {
		t.Skip("helper environment uses XDG_CONFIG_HOME")
	}

	configDir := t.TempDir()
	runHelper := func(key string, expectSuspended bool) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestKeyringSuspensionPersistsAcrossProcesses$")
		env := append(os.Environ(),
			"MERCURY_KEYRING_STATE_HELPER=1",
			"MERCURY_STORE_KEY="+key,
			"XDG_CONFIG_HOME="+configDir,
		)
		if expectSuspended {
			env = append(env, "MERCURY_EXPECT_SUSPENDED=1")
		}
		cmd.Env = env
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v", output, err)
		}
	}

	for index := 0; index < keyringTimeoutThreshold; index++ {
		runHelper(fmt.Sprintf("key-%d", index), false)
	}
	runHelper("suspended", true)

	previousPath := credentialsPathFunc
	credentialsPathFunc = func() (string, error) {
		return filepath.Join(configDir, "mercury", "credentials.json"), nil
	}
	t.Cleanup(func() { credentialsPathFunc = previousPath })
	state, err := loadKeyringState()
	require.NoError(t, err)
	require.Equal(t, keyringTimeoutThreshold, state.ConsecutiveTimeouts)
	require.True(t, state.suspended())
}
