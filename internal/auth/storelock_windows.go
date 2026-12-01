//go:build windows

package auth

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

type platformStoreLocker struct{}

func (platformStoreLocker) Lock(path string, timeout time.Duration) (func() error, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	overlapped := new(windows.Overlapped)
	handle := windows.Handle(file.Fd())
	deadline := time.Now().Add(timeout)
	for {
		err = windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, overlapped)
		if err == nil {
			return func() error {
				return errors.Join(windows.UnlockFileEx(handle, 0, 1, 0, overlapped), file.Close())
			}, nil
		}
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			_ = file.Close()
			return nil, err
		}
		if time.Now().After(deadline) {
			_ = file.Close()
			return nil, fmt.Errorf("timed out waiting for the Mercury credential store lock %s", path)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func syncDirectory(string) error { return nil }
