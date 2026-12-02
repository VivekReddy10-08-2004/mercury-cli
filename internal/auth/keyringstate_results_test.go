package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"
)

// memoryKeyring is an in-process fake keyring whose calls tests can delay or fail.
type memoryKeyring struct {
	mu     sync.Mutex
	values map[string]string
}

func installMemoryKeyring(t *testing.T) *memoryKeyring {
	t.Helper()
	fake := &memoryKeyring{values: map[string]string{}}
	keyringSetCall = func(_, user, secret string) error {
		fake.set(user, secret)
		return nil
	}
	keyringGetCall = func(_, user string) (string, error) {
		return fake.get(user)
	}
	keyringDeleteCall = func(_, user string) error {
		return fake.delete(user)
	}
	return fake
}

func (k *memoryKeyring) set(user, secret string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.values[user] = secret
}

func (k *memoryKeyring) get(user string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	secret, ok := k.values[user]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return secret, nil
}

func (k *memoryKeyring) delete(user string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.values[user]; !ok {
		return keyring.ErrNotFound
	}
	delete(k.values, user)
	return nil
}

func writeKeyringState(t *testing.T, state *keyringState) {
	t.Helper()
	require.NoError(t, saveKeyringState(state))
}

func requireKeyState(t *testing.T, key string, generation int, retired ...string) *keyringState {
	t.Helper()
	state, err := loadKeyringState()
	require.NoError(t, err)
	keyState := state.forKey(key)
	require.Equal(t, generation, keyState.Generation, "generation")
	require.ElementsMatch(t, retired, keyState.Retired, "retired keys")
	require.Empty(t, keyState.Pending, "pending")
	return state
}

func TestConfirmedSetErrorFallsBackWithoutRetiring(t *testing.T) {
	setupKeyringStateStorage(t)
	installMemoryKeyring(t)
	state := newKeyringState()
	state.ConsecutiveTimeouts = 2
	writeKeyringState(t, state)
	keyringSetCall = func(string, string, string) error { return errors.New("keyring locked") }

	result, err := SaveToken("production", tokensNamed("fallback"), SaveOptions{})
	require.NoError(t, err)
	require.True(t, result.FellBack)
	require.Equal(t, StorageFile, result.Kind)

	after := requireKeyState(t, "production", 0)
	require.Zero(t, after.ConsecutiveTimeouts, "a confirmed error resets the timeout count")
	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageFile, kind)
	require.Equal(t, "fallback", loaded.AccessToken)
}

func TestConfirmedDeleteErrorReturnsErrorWithoutRetiring(t *testing.T) {
	setupKeyringStateStorage(t)
	installMemoryKeyring(t)
	_, err := SaveToken("production", tokensNamed("signed-in"), SaveOptions{})
	require.NoError(t, err)
	keyringDeleteCall = func(string, string) error { return errors.New("access denied") }

	_, err = ClearToken("production")
	require.ErrorContains(t, err, "access denied")

	requireKeyState(t, "production", 0)
	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageKeyring, kind)
	require.Equal(t, "signed-in", loaded.AccessToken)
}

func TestDeleteNotFoundCountsAsConfirmed(t *testing.T) {
	setupKeyringStateStorage(t)
	installMemoryKeyring(t)
	state := newKeyringState()
	state.ConsecutiveTimeouts = 2
	writeKeyringState(t, state)

	result, err := ClearToken("production")
	require.NoError(t, err)
	require.Zero(t, result.PendingKeys)

	after := requireKeyState(t, "production", 0)
	require.Zero(t, after.ConsecutiveTimeouts)
}

func TestCleanupTimeoutOnRetiredKeyKeepsGeneration(t *testing.T) {
	setupKeyringStateStorage(t)
	installMemoryKeyring(t)
	state := newKeyringState()
	state.Keys["production"] = &keyringKeyState{Generation: 1, Retired: []string{"production"}}
	writeKeyringState(t, state)
	keyringDeleteCall = func(string, string) error {
		time.Sleep(20 * time.Millisecond)
		return nil
	}

	require.NoError(t, WithStore(func(tx *StoreTx) error {
		_, _, err := tx.LoadToken("production")
		return err
	}))

	after := requireKeyState(t, "production", 1, "production")
	require.Equal(t, 1, after.ConsecutiveTimeouts)
}

func TestCrashBetweenRetirementWritesBumpsGenerationOnce(t *testing.T) {
	cases := map[string]*keyringKeyState{
		// The token reached credentials.json, but keyring-state.json still
		// records the intent: the second write never happened.
		"retirement not recorded": {Generation: 0, Pending: "production"},
		// The key is already retired; finishing again must not bump gen.
		"retirement already recorded": {Generation: 1, Retired: []string{"production"}, Pending: "production"},
	}
	for name, keyState := range cases {
		t.Run(name, func(t *testing.T) {
			dir := setupKeyringStateStorage(t)
			installMemoryKeyring(t)
			seedFallbackFile(t, dir, credentialsFile{"production": tokensNamed("from-file")})
			state := newKeyringState()
			state.Keys["production"] = keyState
			writeKeyringState(t, state)
			keyringDeleteCall = func(string, string) error {
				time.Sleep(20 * time.Millisecond)
				return nil
			}

			for range 2 {
				loaded, kind, err := LoadToken("production")
				require.NoError(t, err)
				require.Equal(t, StorageFile, kind)
				require.Equal(t, "from-file", loaded.AccessToken)
				requireKeyState(t, "production", 1, "production")
			}
		})
	}
}

func TestCrashDuringKeyringCallLeavesPendingForNextProcess(t *testing.T) {
	if os.Getenv("MERCURY_KEYRING_CRASH_HELPER") == "1" {
		keyring.MockInit()
		keyringSetCall = func(string, string, string) error {
			os.Exit(3) // the process dies mid-call, before any result is recorded
			return nil
		}
		_, _ = SaveToken("production", sampleTokens(), SaveOptions{})
		return
	}
	if runtime.GOOS == "windows" {
		t.Skip("helper environment uses XDG_CONFIG_HOME")
	}

	configDir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCrashDuringKeyringCallLeavesPendingForNextProcess$")
	cmd.Env = append(os.Environ(), "MERCURY_KEYRING_CRASH_HELPER=1", "XDG_CONFIG_HOME="+configDir)
	output, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr, "%s", output)
	require.Equal(t, 3, exitErr.ExitCode(), "%s", output)

	setupKeyringStateStorage(t)
	installMemoryKeyring(t)
	credentialsPathFunc = func() (string, error) {
		return filepath.Join(configDir, "mercury", "credentials.json"), nil
	}
	state, err := loadKeyringState()
	require.NoError(t, err)
	require.Equal(t, "production", state.Keys["production"].Pending)

	loaded, _, err := LoadToken("production")
	require.NoError(t, err)
	require.Nil(t, loaded)
	// The interrupted key is retired, then cleaned up because the fake
	// keyring confirms the delete.
	requireKeyState(t, "production", 1)
}

func TestGenerationsNeverReusedAcrossLogoutAndLogin(t *testing.T) {
	setupKeyringStateStorage(t)
	fake := installMemoryKeyring(t)
	var mu sync.Mutex
	timedOut := map[string]bool{}
	attempted := map[string]bool{}
	var late sync.WaitGroup
	keyringSetCall = func(_, user, secret string) error {
		mu.Lock()
		reused := timedOut[user]
		mu.Unlock()
		if reused {
			t.Errorf("Set reused %q after an indeterminate delete", user)
		}
		fake.set(user, secret)
		return nil
	}
	// The first delete of each physical key times out and lands late.
	keyringDeleteCall = func(_, user string) error {
		mu.Lock()
		first := !attempted[user]
		attempted[user] = true
		if first {
			timedOut[user] = true
			late.Add(1)
		}
		mu.Unlock()
		if first {
			defer late.Done()
			time.Sleep(20 * time.Millisecond)
		}
		return fake.delete(user)
	}

	for cycle := range 3 {
		name := fmt.Sprintf("login-%d", cycle)
		_, err := SaveToken("production", tokensNamed(name), SaveOptions{ProbeWhileSuspended: true})
		require.NoError(t, err)
		loaded, _, err := LoadToken("production")
		require.NoError(t, err)
		require.Equal(t, name, loaded.AccessToken)

		cleared, err := ClearToken("production")
		require.NoError(t, err)
		require.Positive(t, cleared.PendingKeys)
	}

	_, err := SaveToken("production", tokensNamed("final"), SaveOptions{ProbeWhileSuspended: true})
	require.NoError(t, err)
	late.Wait()

	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageKeyring, kind)
	require.Equal(t, "final", loaded.AccessToken)
	state, err := loadKeyringState()
	require.NoError(t, err)
	require.Equal(t, 3, state.Keys["production"].Generation)
}

// fileKeyring is a fake keyring shared between processes through a directory.
// Set and Delete sometimes take longer than the timeout and land late.
type fileKeyring struct {
	dir  string
	rng  *rand.Rand
	mu   sync.Mutex
	slow time.Duration
}

func (k *fileKeyring) path(user string) string {
	return filepath.Join(k.dir, url.PathEscape(user))
}

// oneIn reports true with probability 1/n. Delayed keyring calls run in
// their own goroutines, so the shared generator needs the lock.
func (k *fileKeyring) oneIn(n int) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.rng.IntN(n) == 0
}

func (k *fileKeyring) delay() {
	if k.oneIn(4) {
		time.Sleep(k.slow)
	}
}

func (k *fileKeyring) install() {
	keyringSetCall = func(_, user, secret string) error {
		k.delay()
		temp := k.path(user) + ".tmp-" + strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		if err := os.WriteFile(temp, []byte(secret), 0600); err != nil {
			return err
		}
		return os.Rename(temp, k.path(user))
	}
	keyringGetCall = func(_, user string) (string, error) {
		data, err := os.ReadFile(k.path(user))
		if os.IsNotExist(err) {
			return "", keyring.ErrNotFound
		}
		return string(data), err
	}
	keyringDeleteCall = func(_, user string) error {
		k.delay()
		err := os.Remove(k.path(user))
		if os.IsNotExist(err) {
			return keyring.ErrNotFound
		}
		return err
	}
}

func TestRandomizedConcurrentProcessesKeepCurrentTokens(t *testing.T) {
	if os.Getenv("MERCURY_RANDOM_KEYRING_HELPER") == "1" {
		runRandomizedKeyringHelper(t)
		return
	}
	if runtime.GOOS == "windows" {
		t.Skip("helper environment uses XDG_CONFIG_HOME")
	}

	configDir := t.TempDir()
	keyringDir := t.TempDir()
	const processCount = 6
	seed := time.Now().UnixNano()
	errs := make(chan error, processCount)
	var wg sync.WaitGroup
	for i := range processCount {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestRandomizedConcurrentProcessesKeepCurrentTokens$")
			cmd.Env = append(os.Environ(),
				"MERCURY_RANDOM_KEYRING_HELPER=1",
				"MERCURY_STORE_KEY="+fmt.Sprintf("key-%d", i),
				"MERCURY_KEYRING_DIR="+keyringDir,
				"MERCURY_RANDOM_SEED="+strconv.FormatInt(seed+int64(i), 10),
				"XDG_CONFIG_HOME="+configDir,
			)
			if output, err := cmd.CombinedOutput(); err != nil {
				errs <- fmt.Errorf("process %d (seed %d): %s: %w", i, seed+int64(i), output, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	setupKeyringStateStorage(t)
	credentialsPathFunc = func() (string, error) {
		return filepath.Join(configDir, "mercury", "credentials.json"), nil
	}
	(&fileKeyring{dir: keyringDir, rng: rand.New(rand.NewPCG(0, 0))}).install()
	for i := range processCount {
		key := fmt.Sprintf("key-%d", i)
		loaded, _, err := LoadToken(key)
		require.NoError(t, err, "seed %d", seed)
		require.NotNil(t, loaded, "%s lost its final token (seed %d)", key, seed)
		require.Equal(t, key+"-final", loaded.AccessToken, "seed %d", seed)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "mercury", "keyring-state.json"))
	require.NoError(t, err)
	var state keyringState
	require.NoError(t, json.Unmarshal(data, &state))
	require.NoError(t, state.validate())
}

func runRandomizedKeyringHelper(t *testing.T) {
	seed, err := strconv.ParseInt(os.Getenv("MERCURY_RANDOM_SEED"), 10, 64)
	require.NoError(t, err)
	keyringOperationTimeout = 10 * time.Millisecond
	fake := &fileKeyring{
		dir:  os.Getenv("MERCURY_KEYRING_DIR"),
		rng:  rand.New(rand.NewPCG(uint64(seed), 0)),
		slow: 30 * time.Millisecond,
	}
	fake.install()
	key := os.Getenv("MERCURY_STORE_KEY")

	for step := range 8 {
		if fake.oneIn(3) {
			_, err := ClearToken(key)
			require.NoError(t, err)
			loaded, _, err := LoadToken(key)
			require.NoError(t, err)
			require.Nil(t, loaded, "step %d: token loaded after logout", step)
			continue
		}
		name := fmt.Sprintf("%s-%d", key, step)
		_, err := SaveToken(key, tokensNamed(name), SaveOptions{})
		require.NoError(t, err)
		loaded, _, err := LoadToken(key)
		require.NoError(t, err)
		require.NotNil(t, loaded, "step %d: saved token missing", step)
		require.Equal(t, name, loaded.AccessToken, "step %d", step)
	}

	_, err = SaveToken(key, tokensNamed(key+"-final"), SaveOptions{})
	require.NoError(t, err)
	time.Sleep(3 * fake.slow) // let late Set and Delete calls land
	loaded, _, err := LoadToken(key)
	require.NoError(t, err)
	require.NotNil(t, loaded)
	require.Equal(t, key+"-final", loaded.AccessToken)
}

func TestSuspendedSaveIsNotShadowedByOlderKeyringEntry(t *testing.T) {
	setupKeyringStateStorage(t)
	installMemoryKeyring(t)
	_, err := SaveToken("production", tokensNamed("older"), SaveOptions{})
	require.NoError(t, err)

	state, err := loadKeyringState()
	require.NoError(t, err)
	state.ConsecutiveTimeouts = keyringTimeoutThreshold
	state.SuspendedUntil = time.Now().Add(time.Hour)
	writeKeyringState(t, state)

	result, err := SaveToken("production", tokensNamed("newer"), SaveOptions{})
	require.NoError(t, err)
	require.True(t, result.FellBack)

	loaded, _, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, "newer", loaded.AccessToken)
}

func TestIntentWriteFailureFailsInsteadOfBeingShadowed(t *testing.T) {
	setupKeyringStateStorage(t)
	installMemoryKeyring(t)
	_, err := SaveToken("production", tokensNamed("older"), SaveOptions{})
	require.NoError(t, err)

	keyringStateRename = func(string, string) error { return errors.New("state disk full") }
	_, err = SaveToken("production", tokensNamed("newer"), SaveOptions{})
	keyringStateRename = os.Rename
	require.ErrorContains(t, err, "recording keyring intent", "the save must not claim success")

	loaded, _, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, "older", loaded.AccessToken, "nothing changed")
}
