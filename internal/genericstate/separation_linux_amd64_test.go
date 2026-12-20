// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package genericstate_test

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

func secureTestDirectory(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestStateDirectoryKindRefusesBothOpeningOrders(t *testing.T) {
	genericRoot := secureTestDirectory(t)
	generic, err := genericstate.Open(genericRoot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := state.Open(genericRoot); err == nil {
		t.Fatal("MTC store opened a generic account directory")
	}
	if err := generic.Close(); err != nil {
		t.Fatal(err)
	}
	mtcRoot := secureTestDirectory(t)
	mtc, err := state.Open(mtcRoot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := genericstate.Open(mtcRoot); err == nil {
		t.Fatal("generic account store opened an MTC directory")
	}
	if err := mtc.Close(); err != nil {
		t.Fatal(err)
	}
	missingLockRoot := secureTestDirectory(t)
	if err := os.WriteFile(filepath.Join(missingLockRoot, "account-key"),
		[]byte("legacy key"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := genericstate.Open(missingLockRoot); err == nil {
		t.Fatal("legacy MTC key without lock was absorbed by generic store")
	}
}

func TestStateDirectoryKindConcurrentFirstOpening(t *testing.T) {
	root := secureTestDirectory(t)
	start := make(chan struct{})
	results := make(chan bool, 2)
	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		<-start
		store, err := genericstate.Open(root)
		if err == nil {
			defer store.Close()
		}
		results <- err == nil
	}()
	go func() {
		defer workers.Done()
		<-start
		store, err := state.Open(root)
		if err == nil {
			defer store.Close()
		}
		results <- err == nil
	}()
	close(start)
	workers.Wait()
	first := <-results
	second := <-results
	if first == second {
		t.Fatalf("concurrent claims both succeeded or both failed: %t %t", first, second)
	}
}

func TestStateDirectoryKindRejectsIncompleteMarkerAndLegacyMTC(t *testing.T) {
	root := secureTestDirectory(t)
	if err := os.WriteFile(filepath.Join(root, ".state-kind"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := genericstate.Open(root); err == nil {
		t.Fatal("incomplete marker was accepted by generic store")
	}
	if _, err := state.Open(root); err == nil {
		t.Fatal("incomplete marker was accepted by MTC store")
	}
	legacyRoot := secureTestDirectory(t)
	if err := os.WriteFile(filepath.Join(legacyRoot, ".lock"), []byte(""), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := genericstate.Open(legacyRoot); err == nil {
		t.Fatal("legacy MTC directory was absorbed by generic store")
	}
	mtc, err := state.Open(legacyRoot)
	if err != nil {
		t.Fatal("legacy MTC directory could not retain its own type:", err)
	}
	if err := mtc.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStateDirectoryKindRejectsNamedPipeMarker(t *testing.T) {
	root := secureTestDirectory(t)
	if err := syscall.Mkfifo(filepath.Join(root, ".state-kind"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := genericstate.Open(root); err == nil {
		t.Fatal("named pipe marker was accepted by generic store")
	}
	if _, err := state.Open(root); err == nil {
		t.Fatal("named pipe marker was accepted by MTC store")
	}
}
