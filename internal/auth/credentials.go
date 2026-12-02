package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/zalando/go-keyring"
)

const keyringService = "mercury-cli"

var (
	errKeyringTimeout       = errors.New("keyring operation timed out")
	atomicRename            = os.Rename
	keyringOperationTimeout = 3 * time.Second
	keyringSetCall          = keyring.Set
	keyringGetCall          = keyring.Get
	keyringDeleteCall       = keyring.Delete
)

// TokenSet holds OAuth tokens for a single environment.
type TokenSet struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	TokenType    string    `json:"token_type"`
	Expiry       time.Time `json:"expiry"`
}

// IsExpired returns true if the access token is expired or will expire within 30 seconds.
func (t *TokenSet) IsExpired() bool {
	return time.Now().After(t.Expiry.Add(-30 * time.Second))
}

type StorageKind string

const (
	StorageNone    StorageKind = "none"
	StorageKeyring StorageKind = "keyring"
	StorageFile    StorageKind = "file"
)

type SaveOptions struct {
	ProbeWhileSuspended bool
}

type SaveResult struct {
	Kind                StorageKind
	FellBack            bool
	FallbackPath        string
	PlaintextRemains    bool
	KeyringSuspended    bool
	SuspendedUntil      time.Time
	ConsecutiveTimeouts int
}

type StorageStatus struct {
	InUse               StorageKind
	PlaintextCopy       bool
	Path                string
	PendingKeys         int
	KeyringSuspended    bool
	SuspendedUntil      time.Time
	ConsecutiveTimeouts int
}

type ClearResult struct {
	FileEntryDeleted bool
	PendingKeys      int
}

// PlaintextCredentialDeleteError identifies a fallback entry that could not be
// deleted, so logout can report the affected path without claiming success.
type PlaintextCredentialDeleteError struct {
	Path string
	Err  error
}

func (e *PlaintextCredentialDeleteError) Error() string {
	return fmt.Sprintf("deleting plaintext credential entry from %s: %v", e.Path, e.Err)
}

func (e *PlaintextCredentialDeleteError) Unwrap() error { return e.Err }

// LoadToken is lock-free unless it must recover an interrupted keyring mutation.
func LoadToken(key string) (*TokenSet, StorageKind, error) {
	state, err := loadKeyringState()
	if err != nil {
		return nil, StorageNone, err
	}
	if state.forKey(key).Pending != "" {
		var tokens *TokenSet
		var kind StorageKind
		err := WithStore(func(tx *StoreTx) error {
			var err error
			tokens, kind, err = tx.LoadToken(key)
			return err
		})
		return tokens, kind, err
	}
	return loadToken(key, state)
}

func loadToken(key string, state *keyringState) (*TokenSet, StorageKind, error) {
	physical := physicalKey(key, state.forKey(key).Generation)
	if secret, err := keyringGet(keyringService, physical); err == nil {
		var tokens TokenSet
		if err := json.Unmarshal([]byte(secret), &tokens); err != nil {
			return nil, StorageNone, fmt.Errorf("parsing stored credentials: %w", err)
		}
		return &tokens, StorageKeyring, nil
	}

	file, err := loadCredentialsFile()
	if err != nil {
		return nil, StorageNone, fmt.Errorf("reading fallback credentials: %w", err)
	}
	tokens := file[key]
	if tokens == nil {
		return nil, StorageNone, nil
	}
	return tokens, StorageFile, nil
}

// InspectStorage reports every known location for a key without taking the store lock.
func InspectStorage(key string) (StorageStatus, error) {
	state, err := loadKeyringState()
	if err != nil {
		return StorageStatus{}, err
	}
	if state.forKey(key).Pending != "" {
		if err := WithStore(func(tx *StoreTx) error {
			_, _, err := tx.LoadToken(key)
			return err
		}); err != nil {
			return StorageStatus{}, err
		}
		state, err = loadKeyringState()
		if err != nil {
			return StorageStatus{}, err
		}
	}
	path, err := CredentialsPath()
	if err != nil {
		return StorageStatus{}, err
	}
	file, err := loadCredentialsFile()
	if err != nil {
		return StorageStatus{}, fmt.Errorf("reading fallback credentials: %w", err)
	}
	keyState := state.forKey(key)
	status := StorageStatus{
		Path:                path,
		PlaintextCopy:       file[key] != nil,
		PendingKeys:         len(keyState.Retired),
		KeyringSuspended:    state.suspended(),
		SuspendedUntil:      state.SuspendedUntil,
		ConsecutiveTimeouts: state.ConsecutiveTimeouts,
	}

	if secret, err := keyringGet(keyringService, physicalKey(key, keyState.Generation)); err == nil {
		var tokens TokenSet
		if err := json.Unmarshal([]byte(secret), &tokens); err != nil {
			return StorageStatus{}, fmt.Errorf("parsing stored credentials: %w", err)
		}
		status.InUse = StorageKeyring
	} else if status.PlaintextCopy {
		status.InUse = StorageFile
	} else {
		status.InUse = StorageNone
	}
	return status, nil
}

// SaveToken locks the store once and saves one token set.
func SaveToken(key string, tokens *TokenSet, opts SaveOptions) (SaveResult, error) {
	var result SaveResult
	err := WithStore(func(tx *StoreTx) error {
		var err error
		result, err = tx.SaveToken(key, tokens, opts)
		return err
	})
	return result, err
}

// ClearToken locks the store once and removes a token from every current backend.
func ClearToken(key string) (ClearResult, error) {
	var result ClearResult
	err := WithStore(func(tx *StoreTx) error {
		var err error
		result, err = tx.ClearToken(key)
		return err
	})
	return result, err
}

// StoreTx exposes helpers that require WithStore's lock and never reacquire it.
type StoreTx struct{ locked struct{} }

func (tx *StoreTx) LoadToken(key string) (*TokenSet, StorageKind, error) {
	state, err := tx.prepareKeyringState(key, 3, true)
	if err != nil {
		return nil, StorageNone, err
	}
	return loadToken(key, state)
}

func (tx *StoreTx) SaveToken(key string, tokens *TokenSet, opts SaveOptions) (SaveResult, error) {
	data, err := json.Marshal(tokens)
	if err != nil {
		return SaveResult{}, err
	}
	path, pathErr := CredentialsPath()
	state, err := tx.prepareKeyringState(key, 3, true)
	if err != nil {
		return SaveResult{}, err
	}
	if state.suspended() && !opts.ProbeWhileSuspended {
		result, err := saveTokenToFallback(key, tokens, path, pathErr, state)
		if err != nil {
			return result, err
		}
		// The current keyring key may hold an older token, and loads read the
		// keyring first. Retire it without calling the keyring so the file wins.
		state.retireCurrent(key)
		if err := saveKeyringState(state); err != nil {
			return SaveResult{}, fmt.Errorf("retiring keyring key while suspended: %w", err)
		}
		return result, nil
	}

	keyState := state.forKey(key)
	physical := physicalKey(key, keyState.Generation)
	keyState.Pending = physical
	if err := saveKeyringState(state); err != nil {
		// Without a recorded intent we can neither call the keyring nor retire
		// its current key, and a fallback write would be shadowed by any older
		// keyring entry. Fail instead of reporting a save that won't load.
		return SaveResult{}, fmt.Errorf("recording keyring intent: %w", err)
	}

	setErr := keyringSet(keyringService, physical, string(data))
	if errors.Is(setErr, errKeyringTimeout) {
		result, fallbackErr := saveTokenToFallback(key, tokens, path, pathErr, state)
		state.retireCurrent(key)
		state.recordTimeout()
		if err := saveKeyringState(state); err != nil {
			return SaveResult{}, fmt.Errorf("retiring timed-out keyring key: %w", err)
		}
		result.KeyringSuspended = state.suspended()
		result.SuspendedUntil = state.SuspendedUntil
		result.ConsecutiveTimeouts = state.ConsecutiveTimeouts
		return result, fallbackErr
	}

	state.recordConfirmedCall()
	keyState.Pending = ""
	_ = saveKeyringState(state)
	if setErr == nil {
		result := SaveResult{Kind: StorageKeyring}
		if pathErr != nil {
			result.PlaintextRemains = true
			return result, nil
		}
		if _, err := clearCredentialsFileEntry(key); err != nil {
			result.PlaintextRemains = true
			result.FallbackPath = path
		}
		return result, nil
	}

	// A failed Set can leave an older value at the current physical key.
	_ = tx.deletePhysicalKey(state, key, physical, true)
	return saveTokenToFallback(key, tokens, path, pathErr, state)
}

func saveTokenToFallback(key string, tokens *TokenSet, path string, pathErr error, state *keyringState) (SaveResult, error) {
	file, err := loadCredentialsFile()
	if err != nil {
		return SaveResult{}, fmt.Errorf("reading fallback credentials: %w", err)
	}
	file[key] = tokens
	if err := saveCredentialsFile(file); err != nil {
		return SaveResult{}, fmt.Errorf("writing fallback credentials: %w", err)
	}
	if pathErr != nil {
		return SaveResult{}, pathErr
	}
	return SaveResult{
		Kind:                StorageFile,
		FellBack:            true,
		FallbackPath:        path,
		KeyringSuspended:    state.suspended(),
		SuspendedUntil:      state.SuspendedUntil,
		ConsecutiveTimeouts: state.ConsecutiveTimeouts,
	}, nil
}

func (tx *StoreTx) ClearToken(key string) (ClearResult, error) {
	result := ClearResult{}
	state, err := tx.prepareKeyringState(key, 0, false)
	if err != nil {
		return result, err
	}
	if state.suspended() {
		state.retireCurrent(key)
		if err := saveKeyringState(state); err != nil {
			return result, err
		}
	} else {
		keyState := state.forKey(key)
		physical := physicalKey(key, keyState.Generation)
		if err := tx.deletePhysicalKey(state, key, physical, true); err != nil {
			return result, fmt.Errorf("clearing keyring credentials: %w", err)
		}
	}
	result.PendingKeys = len(state.forKey(key).Retired)

	deleted, err := clearCredentialsFileEntry(key)
	result.FileEntryDeleted = deleted
	if err != nil {
		path, _ := CredentialsPath()
		return result, &PlaintextCredentialDeleteError{Path: path, Err: err}
	}
	return result, nil
}

func (tx *StoreTx) prepareKeyringState(key string, cleanupLimit int, cleanupBestEffort bool) (*keyringState, error) {
	state, err := loadKeyringState()
	if err != nil {
		return nil, err
	}
	if state.recoverPending(key) {
		if err := saveKeyringState(state); err != nil {
			return nil, fmt.Errorf("retiring interrupted keyring key: %w", err)
		}
	}
	if err := tx.cleanupRetired(state, key, cleanupLimit, cleanupBestEffort); err != nil {
		return nil, err
	}
	return state, nil
}

func (tx *StoreTx) cleanupRetired(state *keyringState, key string, limit int, bestEffort bool) error {
	retired := append([]string(nil), state.forKey(key).Retired...)
	for index, physical := range retired {
		if (limit > 0 && index >= limit) || state.suspended() {
			break
		}
		if err := tx.deletePhysicalKey(state, key, physical, false); err != nil && !bestEffort {
			return fmt.Errorf("cleaning retired keyring key: %w", err)
		}
	}
	return nil
}

func (tx *StoreTx) deletePhysicalKey(state *keyringState, key, physical string, current bool) error {
	keyState := state.forKey(key)
	keyState.Pending = physical
	if err := saveKeyringState(state); err != nil {
		keyState.Pending = ""
		return err
	}

	deleteErr := keyringDelete(keyringService, physical)
	if errors.Is(deleteErr, errKeyringTimeout) {
		if current {
			state.retireCurrent(key)
		} else {
			keyState.Pending = ""
		}
		state.recordTimeout()
		return saveKeyringState(state)
	}

	state.recordConfirmedCall()
	keyState.Pending = ""
	if deleteErr == nil || errors.Is(deleteErr, keyring.ErrNotFound) {
		removeRetiredKey(keyState, physical)
	}
	_ = saveKeyringState(state)
	if deleteErr != nil && !errors.Is(deleteErr, keyring.ErrNotFound) {
		return deleteErr
	}
	return nil
}

func removeRetiredKey(state *keyringKeyState, physical string) {
	for index, retired := range state.Retired {
		if retired == physical {
			state.Retired = append(state.Retired[:index], state.Retired[index+1:]...)
			return
		}
	}
}

// Timeouts protect against Secret Service / kwalletd hangs on Linux.

func keyringSet(service, user, secret string) error {
	ch := make(chan error, 1)
	call := keyringSetCall
	go func() { ch <- call(service, user, secret) }()
	select {
	case err := <-ch:
		return err
	case <-time.After(keyringOperationTimeout):
		return errKeyringTimeout
	}
}

func keyringGet(service, user string) (string, error) {
	type result struct {
		val string
		err error
	}
	ch := make(chan result, 1)
	call := keyringGetCall
	go func() {
		v, e := call(service, user)
		ch <- result{v, e}
	}()
	select {
	case r := <-ch:
		return r.val, r.err
	case <-time.After(keyringOperationTimeout):
		return "", errKeyringTimeout
	}
}

func keyringDelete(service, user string) error {
	ch := make(chan error, 1)
	call := keyringDeleteCall
	go func() { ch <- call(service, user) }()
	select {
	case err := <-ch:
		return err
	case <-time.After(keyringOperationTimeout):
		return errKeyringTimeout
	}
}

type credentialsFile map[string]*TokenSet

// credentialsPathFunc resolves the fallback file path. Tests swap it to
// redirect writes into a t.TempDir() so they don't touch ~/.config/mercury.
var credentialsPathFunc = defaultCredentialsPath

func CredentialsPath() (string, error) {
	return credentialsPathFunc()
}

func defaultCredentialsPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "mercury", "credentials.json"), nil
}

func loadCredentialsFile() (credentialsFile, error) {
	path, err := CredentialsPath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return credentialsFile{}, nil
		}
		return nil, err
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0077 != 0 {
			fmt.Fprintf(stderr, "Warning: credentials file %s has permissions %04o; expected 0600.\n", path, info.Mode().Perm())
		}
	}
	var file credentialsFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	if file == nil {
		file = credentialsFile{}
	}
	return file, nil
}

func saveCredentialsFile(file credentialsFile) error {
	path, err := CredentialsPath()
	if err != nil {
		return err
	}
	if len(file) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	return writeFileAtomicWithRename(path, data, mode, atomicRename)
}

func writeFileAtomicWithRename(path string, data []byte, mode os.FileMode, rename func(string, string) error) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return err
	}

	temp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer func() {
		_ = temp.Close()
		if err != nil {
			_ = os.Remove(tempPath)
		}
	}()

	if err = temp.Chmod(mode); err != nil {
		return err
	}
	if _, err = temp.Write(data); err != nil {
		return err
	}
	if err = temp.Sync(); err != nil {
		return err
	}
	if err = temp.Close(); err != nil {
		return err
	}
	if err = rename(tempPath, path); err != nil {
		return err
	}
	if err = os.Chmod(path, mode); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func clearCredentialsFileEntry(key string) (bool, error) {
	file, err := loadCredentialsFile()
	if err != nil {
		return false, err
	}
	if _, ok := file[key]; !ok {
		return true, nil
	}
	delete(file, key)
	if err := saveCredentialsFile(file); err != nil {
		return false, err
	}
	return true, nil
}
