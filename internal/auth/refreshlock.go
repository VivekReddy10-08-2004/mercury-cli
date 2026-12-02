package auth

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const refreshLockTimeout = 20 * time.Second

var credentialRefreshLocker storeLocker = platformStoreLocker{}

func acquireRefreshLock(key string) (func() error, error) {
	path, err := CredentialsPath()
	if err != nil {
		return nil, fmt.Errorf("locating credential store: %w", err)
	}
	lockDir := filepath.Join(filepath.Dir(path), "locks")
	if err := os.MkdirAll(lockDir, 0700); err != nil {
		return nil, fmt.Errorf("creating refresh lock directory: %w", err)
	}
	if err := os.Chmod(lockDir, 0700); err != nil {
		return nil, fmt.Errorf("securing refresh lock directory: %w", err)
	}
	return credentialRefreshLocker.Lock(filepath.Join(lockDir, key+".refresh.lock"), refreshLockTimeout)
}
