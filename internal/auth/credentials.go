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

const (
	keyringService = "mercury-cli"
	keyringTimeout = 3 * time.Second
)

var (
	errKeyringTimeout = errors.New("keyring operation timed out")
	atomicRename      = os.Rename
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
	Kind             StorageKind
	FellBack         bool
	FallbackPath     string
	PlaintextRemains bool
	KeyringSuspended bool
}

type StorageStatus struct {
	InUse         StorageKind
	PlaintextCopy bool
	Path          string
	PendingKeys   int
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

// LoadToken is lock-free and returns the backend the next request will use.
func LoadToken(key string) (*TokenSet, StorageKind, error) {
	return loadToken(key)
}

func loadToken(key string) (*TokenSet, StorageKind, error) {
	if secret, err := keyringGet(keyringService, key); err == nil {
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
	path, err := CredentialsPath()
	if err != nil {
		return StorageStatus{}, err
	}
	file, err := loadCredentialsFile()
	if err != nil {
		return StorageStatus{}, fmt.Errorf("reading fallback credentials: %w", err)
	}
	status := StorageStatus{Path: path, PlaintextCopy: file[key] != nil}

	if secret, err := keyringGet(keyringService, key); err == nil {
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
	return loadToken(key)
}

func (tx *StoreTx) SaveToken(key string, tokens *TokenSet, _ SaveOptions) (SaveResult, error) {
	data, err := json.Marshal(tokens)
	if err != nil {
		return SaveResult{}, err
	}

	path, pathErr := CredentialsPath()
	if err := keyringSet(keyringService, key, string(data)); err == nil {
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

	// Preserve today's precedence rule: a failed keyring write must not leave
	// an older keyring value shadowing the fresh fallback token.
	_ = keyringDelete(keyringService, key)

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
	return SaveResult{Kind: StorageFile, FellBack: true, FallbackPath: path}, nil
}

func (tx *StoreTx) ClearToken(key string) (ClearResult, error) {
	result := ClearResult{}
	var errs []error
	if err := keyringDelete(keyringService, key); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		errs = append(errs, fmt.Errorf("clearing keyring credentials: %w", err))
	}

	deleted, err := clearCredentialsFileEntry(key)
	result.FileEntryDeleted = deleted
	if err != nil {
		path, _ := CredentialsPath()
		errs = append(errs, &PlaintextCredentialDeleteError{Path: path, Err: err})
	}
	return result, errors.Join(errs...)
}

// Timeouts protect against Secret Service / kwalletd hangs on Linux.

func keyringSet(service, user, secret string) error {
	ch := make(chan error, 1)
	go func() { ch <- keyring.Set(service, user, secret) }()
	select {
	case err := <-ch:
		return err
	case <-time.After(keyringTimeout):
		return errKeyringTimeout
	}
}

func keyringGet(service, user string) (string, error) {
	type result struct {
		val string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, e := keyring.Get(service, user)
		ch <- result{v, e}
	}()
	select {
	case r := <-ch:
		return r.val, r.err
	case <-time.After(keyringTimeout):
		return "", errKeyringTimeout
	}
}

func keyringDelete(service, user string) error {
	ch := make(chan error, 1)
	go func() { ch <- keyring.Delete(service, user) }()
	select {
	case err := <-ch:
		return err
	case <-time.After(keyringTimeout):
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

func writeFileAtomic(path string, data []byte, mode os.FileMode) (err error) {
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
	if err = atomicRename(tempPath, path); err != nil {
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
