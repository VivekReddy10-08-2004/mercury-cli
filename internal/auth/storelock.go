package auth

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const storeLockTimeout = 10 * time.Second

type storeLocker interface {
	Lock(path string, timeout time.Duration) (unlock func() error, err error)
}

var credentialStoreLocker storeLocker = platformStoreLocker{}

// WithStore holds the process-shared credential-store lock for one transaction.
func WithStore(fn func(tx *StoreTx) error) (err error) {
	path, err := CredentialsPath()
	if err != nil {
		return fmt.Errorf("locating credential store: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("creating credential store directory: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return fmt.Errorf("securing credential store directory: %w", err)
	}

	lockPath := filepath.Join(dir, ".lock")
	unlock, err := credentialStoreLocker.Lock(lockPath, storeLockTimeout)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	return fn(&StoreTx{})
}
