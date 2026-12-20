// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMTCAccountDirectoryIsOwnerOnly(t *testing.T) {
	store := testStore(t)
	if _, err := store.AccountDirectory(false); !errors.Is(err, ErrState) {
		t.Fatalf("missing account directory accepted: %v", err)
	}
	path, err := store.AccountDirectory(true)
	if err != nil || filepath.Base(path) != "account" {
		t.Fatalf("account directory not created: %q, %v", path, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("account directory permissions: %v, %v", info, err)
	}
}

func TestMTCAccountDirectoryRejectsSymlink(t *testing.T) {
	store := testStore(t)
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(store.root.Name(), "account")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AccountDirectory(true); !errors.Is(err, ErrState) {
		t.Fatalf("account symlink accepted: %v", err)
	}
}
