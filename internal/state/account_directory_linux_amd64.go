// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// AccountDirectory resolves the MTC profile's separate RFC account store.
// The parent MTC lock must remain held while this path is used.
func (s *Store) AccountDirectory(create bool) (string, error) {
	if s == nil || s.root == nil {
		return "", ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Account keys belong to the account store. A root-level key would make
	// this directory ambiguous, so never create a second account identity.
	keyFD, err := syscall.Openat(int(s.root.Fd()), "account-key",
		syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		_ = syscall.Close(keyFD)
		return "", ErrState
	}
	if !errors.Is(err, syscall.ENOENT) {
		return "", ErrState
	}
	if create {
		err = syscall.Mkdirat(int(s.root.Fd()), "account", 0700)
		if err != nil && !errors.Is(err, syscall.EEXIST) {
			return "", ErrState
		}
		if err == nil && s.root.Sync() != nil {
			return "", ErrState
		}
	}
	path := filepath.Join(s.root.Name(), "account")
	if !secureDirectory(path) {
		return "", ErrState
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return "", ErrState
	}
	return path, nil
}
