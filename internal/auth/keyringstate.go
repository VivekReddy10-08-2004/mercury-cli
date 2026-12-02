package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	keyringStateVersion       = 1
	keyringTimeoutThreshold   = 3
	keyringSuspensionDuration = time.Hour
)

type keyringState struct {
	Version             int                         `json:"version"`
	Keys                map[string]*keyringKeyState `json:"keys"`
	ConsecutiveTimeouts int                         `json:"consecutive_timeouts,omitempty"`
	SuspendedUntil      time.Time                   `json:"suspended_until,omitempty"`
}

type keyringKeyState struct {
	Generation int      `json:"gen"`
	Retired    []string `json:"retired,omitempty"`
	Pending    string   `json:"pending,omitempty"`
}

var (
	keyringStateNow    = time.Now
	keyringStateRename = os.Rename
)

func keyringStatePath() (string, error) {
	credentialsPath, err := CredentialsPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(credentialsPath), "keyring-state.json"), nil
}

func loadKeyringState() (*keyringState, error) {
	path, err := keyringStatePath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return newKeyringState(), nil
		}
		return nil, err
	}

	var state keyringState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("parsing %s: unexpected trailing data", path)
	}
	if err := state.validate(); err != nil {
		return nil, fmt.Errorf("validating %s: %w", path, err)
	}
	return &state, nil
}

func newKeyringState() *keyringState {
	return &keyringState{Version: keyringStateVersion, Keys: map[string]*keyringKeyState{}}
}

func (s *keyringState) validate() error {
	if s.Version != keyringStateVersion {
		return fmt.Errorf("unsupported version %d", s.Version)
	}
	if s.Keys == nil {
		return fmt.Errorf("keys must be an object")
	}
	if s.ConsecutiveTimeouts < 0 {
		return fmt.Errorf("consecutive_timeouts must not be negative")
	}
	for key, state := range s.Keys {
		if key == "" {
			return fmt.Errorf("storage key must not be empty")
		}
		if state == nil || state.Generation < 0 {
			return fmt.Errorf("invalid state for %q", key)
		}
		seen := map[string]bool{}
		for _, retired := range state.Retired {
			if !validRetiredKey(key, retired, state.Generation) || seen[retired] {
				return fmt.Errorf("invalid retired key %q for %q", retired, key)
			}
			seen[retired] = true
		}
		if state.Pending != "" && state.Pending != physicalKey(key, state.Generation) && !seen[state.Pending] {
			return fmt.Errorf("invalid pending key %q for %q", state.Pending, key)
		}
	}
	return nil
}

func validRetiredKey(key, retired string, generation int) bool {
	if retired == key {
		return generation > 0
	}
	suffix, ok := strings.CutPrefix(retired, key+"#")
	if !ok {
		return false
	}
	candidate, err := strconv.Atoi(suffix)
	return err == nil && candidate > 0 && candidate < generation && strconv.Itoa(candidate) == suffix
}

func saveKeyringState(state *keyringState) error {
	path, err := keyringStatePath()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomicWithRename(path, data, 0600, keyringStateRename)
}

func (s *keyringState) forKey(key string) *keyringKeyState {
	state := s.Keys[key]
	if state == nil {
		state = &keyringKeyState{}
		s.Keys[key] = state
	}
	return state
}

func (s *keyringState) recoverPending(key string) bool {
	state := s.forKey(key)
	if state.Pending == "" {
		return false
	}
	if slices.Contains(state.Retired, state.Pending) {
		state.Pending = ""
		return true
	}
	state.Retired = append(state.Retired, state.Pending)
	state.Generation++
	state.Pending = ""
	return true
}

func (s *keyringState) retireCurrent(key string) {
	state := s.forKey(key)
	current := physicalKey(key, state.Generation)
	if !slices.Contains(state.Retired, current) {
		state.Retired = append(state.Retired, current)
	}
	state.Generation++
	state.Pending = ""
}

func (s *keyringState) recordTimeout() {
	s.ConsecutiveTimeouts++
	if s.ConsecutiveTimeouts >= keyringTimeoutThreshold {
		s.SuspendedUntil = keyringStateNow().Add(keyringSuspensionDuration)
	}
}

func (s *keyringState) recordConfirmedCall() {
	s.ConsecutiveTimeouts = 0
	s.SuspendedUntil = time.Time{}
}

func (s *keyringState) suspended() bool {
	return s.SuspendedUntil.After(keyringStateNow())
}

func physicalKey(key string, generation int) string {
	if generation == 0 {
		return key
	}
	return fmt.Sprintf("%s#%d", key, generation)
}
