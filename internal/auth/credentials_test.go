package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/zalando/go-keyring"
)

// setupIsolatedStorage installs an in-memory keyring mock and redirects the
// plaintext fallback path to a per-test temp dir. Returns the temp dir so
// tests can inspect the written file.
func setupIsolatedStorage(t *testing.T) string {
	t.Helper()
	keyring.MockInit()
	tempDir := t.TempDir()
	prev := credentialsPathFunc
	credentialsPathFunc = func() (string, error) {
		return filepath.Join(tempDir, "credentials.json"), nil
	}
	t.Cleanup(func() { credentialsPathFunc = prev })
	return tempDir
}

func sampleTokens() *TokenSet {
	return &TokenSet{
		AccessToken:  "access-abc",
		RefreshToken: "refresh-xyz",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(time.Hour).UTC().Round(time.Second),
	}
}

func seedFallbackFile(t *testing.T, dir string, file credentialsFile) {
	t.Helper()
	data, err := json.MarshalIndent(file, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(dir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "credentials.json"), data, 0600))
}

func TestSaveAndLoadToken_UsesKeyring(t *testing.T) {
	tempDir := setupIsolatedStorage(t)
	tokens := sampleTokens()

	result, err := SaveToken("production", tokens, SaveOptions{})
	require.NoError(t, err)
	require.Equal(t, StorageKeyring, result.Kind)
	require.False(t, result.FellBack, "expected keyring to be used")

	// No plaintext file should exist when the keyring accepted the write.
	_, statErr := os.Stat(filepath.Join(tempDir, "credentials.json"))
	require.True(t, os.IsNotExist(statErr), "expected no fallback file, got: %v", statErr)

	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageKeyring, kind)
	require.NotNil(t, loaded)
	require.Equal(t, tokens.AccessToken, loaded.AccessToken)
	require.Equal(t, tokens.RefreshToken, loaded.RefreshToken)
	require.Equal(t, tokens.TokenType, loaded.TokenType)
	require.WithinDuration(t, tokens.Expiry, loaded.Expiry, time.Second)
}

func TestSaveToken_KeyringErrorFallsBackToFile(t *testing.T) {
	tempDir := setupIsolatedStorage(t)
	keyring.MockInitWithError(errors.New("keyring unavailable"))

	tokens := sampleTokens()
	result, err := SaveToken("production", tokens, SaveOptions{})
	require.NoError(t, err)
	require.Equal(t, StorageFile, result.Kind)
	require.True(t, result.FellBack, "expected plaintext fallback to be used")
	require.Equal(t, filepath.Join(tempDir, "credentials.json"), result.FallbackPath)

	path := filepath.Join(tempDir, "credentials.json")
	info, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Equal(t, os.FileMode(0600), info.Mode().Perm(), "fallback file must be 0600")
	}

	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageFile, kind)
	require.NotNil(t, loaded)
	require.Equal(t, tokens.AccessToken, loaded.AccessToken)
}

func TestSaveToken_SuccessfulKeyringWriteCleansUpStaleFileEntry(t *testing.T) {
	tempDir := setupIsolatedStorage(t)

	// Simulate an upgrade scenario: a prior run wrote to the plaintext file
	// (keyring was unavailable then), and now keyring is working again.
	stale := sampleTokens()
	stale.AccessToken = "stale"
	seedFallbackFile(t, tempDir, credentialsFile{"production": stale})

	fresh := sampleTokens()
	fresh.AccessToken = "fresh"
	result, err := SaveToken("production", fresh, SaveOptions{})
	require.NoError(t, err)
	require.Equal(t, StorageKeyring, result.Kind)
	require.False(t, result.FellBack)

	// The file entry for "production" should be gone — keyring is now the
	// only source of truth for that environment.
	file, err := loadCredentialsFile()
	require.NoError(t, err)
	require.Nil(t, file["production"], "expected stale plaintext entry to be removed")

	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageKeyring, kind)
	require.Equal(t, "fresh", loaded.AccessToken)
}

func TestSaveToken_CleanupPreservesOtherEnvironments(t *testing.T) {
	tempDir := setupIsolatedStorage(t)

	// Sandbox tokens live in the file (e.g., keyring was unavailable at the time
	// of that login). A successful keyring write for "production" must not
	// touch the sandbox entry.
	sandboxTokens := sampleTokens()
	sandboxTokens.AccessToken = "sandbox-token"
	seedFallbackFile(t, tempDir, credentialsFile{"sandbox": sandboxTokens})

	_, err := SaveToken("production", sampleTokens(), SaveOptions{})
	require.NoError(t, err)

	file, err := loadCredentialsFile()
	require.NoError(t, err)
	require.NotNil(t, file["sandbox"], "sandbox entry should be preserved")
	require.Equal(t, "sandbox-token", file["sandbox"].AccessToken)
}

func TestLoadToken_ReadsFromFileWhenKeyringEmpty(t *testing.T) {
	tempDir := setupIsolatedStorage(t)

	legacy := sampleTokens()
	legacy.AccessToken = "legacy-token"
	seedFallbackFile(t, tempDir, credentialsFile{"production": legacy})

	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageFile, kind)
	require.NotNil(t, loaded)
	require.Equal(t, "legacy-token", loaded.AccessToken)
}

func TestLoadToken_ReadsFromFileWhenKeyringErrors(t *testing.T) {
	tempDir := setupIsolatedStorage(t)
	seedFallbackFile(t, tempDir, credentialsFile{"production": sampleTokens()})

	// Install an errorful mock *after* seeding; this mimics a box where the
	// keyring daemon is broken but the file is still readable.
	keyring.MockInitWithError(errors.New("keyring unavailable"))

	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageFile, kind)
	require.NotNil(t, loaded)
	require.Equal(t, "access-abc", loaded.AccessToken)
}

func TestLoadToken_MissingReturnsNil(t *testing.T) {
	setupIsolatedStorage(t)

	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageNone, kind)
	require.Nil(t, loaded)
}

func TestClearToken_RemovesFromBothBackends(t *testing.T) {
	tempDir := setupIsolatedStorage(t)

	_, err := SaveToken("production", sampleTokens(), SaveOptions{})
	require.NoError(t, err)

	// Ensure there's something in the file too so we prove both paths are cleared.
	seedFallbackFile(t, tempDir, credentialsFile{
		"production": sampleTokens(),
		"sandbox":    sampleTokens(),
	})

	result, err := ClearToken("production")
	require.NoError(t, err)
	require.True(t, result.FileEntryDeleted)

	loaded, kind, err := LoadToken("production")
	require.NoError(t, err)
	require.Equal(t, StorageNone, kind)
	require.Nil(t, loaded, "production should be gone from both keyring and file")

	// Sandbox entry in the file must remain.
	file, err := loadCredentialsFile()
	require.NoError(t, err)
	require.NotNil(t, file["sandbox"], "ClearToken(production) should not affect sandbox")
}

func TestClearToken_NoopWhenMissing(t *testing.T) {
	setupIsolatedStorage(t)
	result, err := ClearToken("production")
	require.NoError(t, err)
	require.True(t, result.FileEntryDeleted)
}

func TestSaveToken_AtomicWriteFailurePreservesOriginalFile(t *testing.T) {
	tempDir := setupIsolatedStorage(t)
	keyring.MockInitWithError(errors.New("keyring unavailable"))
	original := sampleTokens()
	original.AccessToken = "original"
	seedFallbackFile(t, tempDir, credentialsFile{"production": original})

	previousRename := atomicRename
	atomicRename = func(string, string) error { return errors.New("rename failed") }
	t.Cleanup(func() { atomicRename = previousRename })

	replacement := sampleTokens()
	replacement.AccessToken = "replacement"
	_, err := SaveToken("production", replacement, SaveOptions{})
	require.ErrorContains(t, err, "rename failed")

	data, err := os.ReadFile(filepath.Join(tempDir, "credentials.json"))
	require.NoError(t, err)
	var file credentialsFile
	require.NoError(t, json.Unmarshal(data, &file))
	require.Equal(t, "original", file["production"].AccessToken)
}

func TestSaveToken_RepairsPermissionsAndWarnsOnLooseFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose Unix permission bits")
	}
	tempDir := setupIsolatedStorage(t)
	keyring.MockInitWithError(errors.New("keyring unavailable"))
	seedFallbackFile(t, tempDir, credentialsFile{"production": sampleTokens()})
	path := filepath.Join(tempDir, "credentials.json")
	require.NoError(t, os.Chmod(path, 0644))

	var output bytes.Buffer
	previousStderr := stderr
	stderr = &output
	t.Cleanup(func() { stderr = previousStderr })

	_, err := SaveToken("sandbox", sampleTokens(), SaveOptions{})
	require.NoError(t, err)
	require.Contains(t, output.String(), "expected 0600")

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	dirInfo, err := os.Stat(tempDir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0700), dirInfo.Mode().Perm())
}

func TestSaveToken_ReportsPlaintextCopyWhenCleanupFails(t *testing.T) {
	tempDir := setupIsolatedStorage(t)
	seedFallbackFile(t, tempDir, credentialsFile{
		"production": sampleTokens(),
		"sandbox":    sampleTokens(),
	})

	previousRename := atomicRename
	atomicRename = func(string, string) error { return errors.New("rename failed") }
	t.Cleanup(func() { atomicRename = previousRename })

	result, err := SaveToken("production", sampleTokens(), SaveOptions{})
	require.NoError(t, err)
	require.Equal(t, StorageKeyring, result.Kind)
	require.True(t, result.PlaintextRemains)
	require.Equal(t, filepath.Join(tempDir, "credentials.json"), result.FallbackPath)
}

func TestClearToken_PlaintextFailureLeavesEntryLoadable(t *testing.T) {
	tempDir := setupIsolatedStorage(t)
	seedFallbackFile(t, tempDir, credentialsFile{
		"production": sampleTokens(),
		"sandbox":    sampleTokens(),
	})

	previousRename := atomicRename
	atomicRename = func(string, string) error { return errors.New("rename failed") }
	result, err := ClearToken("production")
	atomicRename = previousRename

	require.Error(t, err)
	require.False(t, result.FileEntryDeleted)
	var deleteErr *PlaintextCredentialDeleteError
	require.ErrorAs(t, err, &deleteErr)
	require.Equal(t, filepath.Join(tempDir, "credentials.json"), deleteErr.Path)

	loaded, kind, loadErr := LoadToken("production")
	require.NoError(t, loadErr)
	require.Equal(t, StorageFile, kind)
	require.NotNil(t, loaded)
}

func TestClearToken_KeyringFailureLeavesPlaintextUntouched(t *testing.T) {
	tempDir := setupIsolatedStorage(t)
	seedFallbackFile(t, tempDir, credentialsFile{"production": sampleTokens()})
	previousDelete := keyringDeleteCall
	keyringDeleteCall = func(string, string) error { return errors.New("delete failed") }
	t.Cleanup(func() { keyringDeleteCall = previousDelete })

	result, err := ClearToken("production")
	require.ErrorContains(t, err, "delete failed")
	require.False(t, result.FileEntryDeleted)
	file, loadErr := loadCredentialsFile()
	require.NoError(t, loadErr)
	require.NotNil(t, file["production"])
}

func TestInspectStorage_ReportsEveryCopyWithoutLocking(t *testing.T) {
	tempDir := setupIsolatedStorage(t)
	locker := &countingStoreLocker{}
	previousLocker := credentialStoreLocker
	credentialStoreLocker = locker
	t.Cleanup(func() { credentialStoreLocker = previousLocker })

	_, err := SaveToken("production", sampleTokens(), SaveOptions{})
	require.NoError(t, err)
	seedFallbackFile(t, tempDir, credentialsFile{"production": sampleTokens()})
	locker.reset()

	status, err := InspectStorage("production")
	require.NoError(t, err)
	require.Equal(t, StorageKeyring, status.InUse)
	require.True(t, status.PlaintextCopy)
	require.Equal(t, filepath.Join(tempDir, "credentials.json"), status.Path)
	require.Equal(t, 0, locker.acquires)
}

func TestInspectStorage_KeyringOnlyAndFileOnly(t *testing.T) {
	t.Run("keyring only", func(t *testing.T) {
		setupIsolatedStorage(t)
		_, err := SaveToken("production", sampleTokens(), SaveOptions{})
		require.NoError(t, err)

		status, err := InspectStorage("production")
		require.NoError(t, err)
		require.Equal(t, StorageKeyring, status.InUse)
		require.False(t, status.PlaintextCopy)
	})

	t.Run("file only", func(t *testing.T) {
		tempDir := setupIsolatedStorage(t)
		seedFallbackFile(t, tempDir, credentialsFile{"production": sampleTokens()})
		keyring.MockInitWithError(errors.New("keyring unavailable"))

		status, err := InspectStorage("production")
		require.NoError(t, err)
		require.Equal(t, StorageFile, status.InUse)
		require.True(t, status.PlaintextCopy)
	})
}

func TestSaveToken_StorageLayerIsSilent(t *testing.T) {
	setupIsolatedStorage(t)
	keyring.MockInitWithError(errors.New("keyring unavailable"))
	var output bytes.Buffer
	previousStderr := stderr
	stderr = &output
	t.Cleanup(func() { stderr = previousStderr })

	_, err := SaveToken("production", sampleTokens(), SaveOptions{})
	require.NoError(t, err)
	require.Empty(t, output.String())
}

func TestWithStore_NestedPublicCallFailsImmediately(t *testing.T) {
	setupIsolatedStorage(t)
	locker := &countingStoreLocker{}
	previousLocker := credentialStoreLocker
	credentialStoreLocker = locker
	t.Cleanup(func() { credentialStoreLocker = previousLocker })

	err := WithStore(func(*StoreTx) error {
		_, err := SaveToken("production", sampleTokens(), SaveOptions{})
		return err
	})
	require.ErrorContains(t, err, "nested store lock")
	require.Equal(t, 2, locker.acquires)
	require.Equal(t, 1, locker.releases)
}

func TestConcurrentProcessSavesPreserveEveryKey(t *testing.T) {
	if os.Getenv("MERCURY_STORE_HELPER") == "1" {
		keyring.MockInitWithError(errors.New("keyring unavailable"))
		key := os.Getenv("MERCURY_STORE_KEY")
		tokens := sampleTokens()
		tokens.AccessToken = key
		_, err := SaveToken(key, tokens, SaveOptions{})
		require.NoError(t, err)
		return
	}
	if runtime.GOOS == "windows" {
		t.Skip("helper environment uses XDG_CONFIG_HOME")
	}

	configDir := t.TempDir()
	const processCount = 8
	errs := make(chan error, processCount)
	var wg sync.WaitGroup
	for i := 0; i < processCount; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := fmt.Sprintf("key-%d", i)
			cmd := exec.Command(os.Args[0], "-test.run=^TestConcurrentProcessSavesPreserveEveryKey$")
			cmd.Env = append(os.Environ(),
				"MERCURY_STORE_HELPER=1",
				"MERCURY_STORE_KEY="+key,
				"XDG_CONFIG_HOME="+configDir,
			)
			if output, err := cmd.CombinedOutput(); err != nil {
				errs <- fmt.Errorf("%s: %w", output, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	data, err := os.ReadFile(filepath.Join(configDir, "mercury", "credentials.json"))
	require.NoError(t, err)
	var file credentialsFile
	require.NoError(t, json.Unmarshal(data, &file))
	require.Len(t, file, processCount)
	for i := 0; i < processCount; i++ {
		key := fmt.Sprintf("key-%d", i)
		require.Equal(t, key, file[key].AccessToken)
	}
}

type countingStoreLocker struct {
	mu       sync.Mutex
	locked   bool
	acquires int
	releases int
}

func (l *countingStoreLocker) Lock(string, time.Duration) (func() error, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.acquires++
	if l.locked {
		return nil, errors.New("nested store lock")
	}
	l.locked = true
	return func() error {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.locked = false
		l.releases++
		return nil
	}, nil
}

func (l *countingStoreLocker) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.acquires = 0
	l.releases = 0
}
