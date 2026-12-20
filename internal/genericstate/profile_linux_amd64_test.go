// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package genericstate

import (
	"errors"
	"os"
	"testing"
)

func TestACMEAccountProfilesCannotShareState(t *testing.T) {
	for _, open := range []struct {
		name  string
		first func(string) (*Store, error)
		other func(string) (*Store, error)
	}{
		{"mtc", OpenMTCAccount, Open},
		{"generic", Open, OpenMTCAccount},
	} {
		t.Run(open.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			store, err := open.first(root)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := open.other(root); !errors.Is(err, ErrState) {
				t.Fatalf("other profile opened same account: %v", err)
			}
			store, err = open.first(root)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
