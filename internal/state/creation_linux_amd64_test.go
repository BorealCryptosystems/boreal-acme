// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func testCreation(subject, csr string) CreationIntent {
	return CreationIntent{
		FormatVersion:   FormatVersion,
		Operation:       "issue",
		DirectoryURL:    "https://ca.example/directory",
		AccountURL:      "https://ca.example/account/1",
		SubjectArtifact: subject,
		CSRArtifact:     csr,
		CSRDigest:       strings.TrimPrefix(csr, "csr-"),
		RequestDigest:   testDigest(2),
		CreatedAt:       time.Unix(1_800_000_000, 0).UTC().Format(time.RFC3339),
	}
}

func TestKnownOrderURLPreservesOpaquePathAndRejectsEmptyPort(t *testing.T) {
	for _, value := range []string{
		"https://ca.example/orders/%2Fopaque?cursor=%25",
		"https://ca.example/orders/a/../b",
	} {
		if !validKnownOrderURL("https://ca.example/directory?tenant=%2F", value) {
			t.Fatalf("valid opaque order URL rejected: %q", value)
		}
	}
	if validKnownOrderURL("https://ca.example/directory",
		"https://ca.example:/orders/one") ||
		validKnownOrderURL("https://%C3%A9.example/directory",
			"https://%C3%A9.example/orders/one") ||
		validKnownOrderURL("https://ca.example:/directory",
			"https://ca.example/orders/one") {
		t.Fatal("empty explicit port was accepted")
	}
}

func TestCreationIntentBlocksSecondOrderAcrossRestart(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	csr := testCSRArtifact(t, store)
	intent := testCreation(subject, csr)
	if err := store.SaveCreation(intent); err != nil {
		t.Fatal(err)
	}
	for _, unsafe := range []string{
		"http://ca.example/order/1",
		"https://foreign.example/order/1",
		"https://ca.example:bad/order/1",
		"https://ca.example/order/1?cursor=%0d%0a",
		"https://ca.example/order/1#",
	} {
		if err := store.SaveKnownCreationOrderURL(unsafe); !errors.Is(err, ErrState) {
			t.Fatalf("insecure known order URL saved: %q, %v", unsafe, err)
		}
	}
	knownURL := "https://ca.example/orders/%7Eone?cursor=2"
	if err := store.SaveKnownCreationOrderURL(knownURL); err != nil {
		t.Fatal(err)
	}
	intent.KnownOrderURL = knownURL
	if err := store.SaveKnownCreationOrderURL("https://ca.example/orders/other"); !errors.Is(err, ErrState) {
		t.Fatalf("known order URL was replaced: %v", err)
	}
	if err := store.SaveCreation(intent); !errors.Is(err, ErrRollback) {
		t.Fatalf("second creation accepted: %v", err)
	}
	root := store.root.Name()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	loaded, exists, err := store.LoadCreation()
	if err != nil || !exists || !reflect.DeepEqual(loaded, intent) {
		t.Fatalf("creation intent lost after restart: %v, %v", exists, err)
	}
	if err := store.ResolveCreationWithPending(); !errors.Is(err, ErrState) {
		t.Fatalf("uncertain order cleared without Location: %v", err)
	}
	pending := PendingOrder{
		FormatVersion: FormatVersion, Operation: intent.Operation,
		DirectoryURL: intent.DirectoryURL, AccountURL: intent.AccountURL,
		OrderURL: knownURL, SubjectArtifact: subject,
		CSRArtifact: csr,
		CreatedAt:   intent.CreatedAt,
	}
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.ResolveCreationWithPending(); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := store.LoadCreation(); err != nil || exists {
		t.Fatalf("confirmed creation remains: %v, %v", exists, err)
	}
}

func TestCreationIntentRefusesWrongPendingAndMalformedState(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	csr := testCSRArtifact(t, store)
	intent := testCreation(subject, csr)
	if err := store.SaveCreation(intent); err != nil {
		t.Fatal(err)
	}
	pending := PendingOrder{
		FormatVersion: FormatVersion, Operation: "issue",
		DirectoryURL: intent.DirectoryURL,
		AccountURL:   "https://ca.example/account/other",
		OrderURL:     "https://ca.example/orders/1", SubjectArtifact: subject,
		CSRArtifact: csr,
		CreatedAt:   intent.CreatedAt,
	}
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	if err := store.ResolveCreationWithPending(); !errors.Is(err, ErrState) {
		t.Fatalf("other account cleared uncertain intent: %v", err)
	}
	if _, exists, err := store.LoadCreation(); err != nil || !exists {
		t.Fatalf("uncertain intent was lost: %v, %v", exists, err)
	}
	path := filepath.Join(store.root.Name(), "creation.json")
	if err := os.WriteFile(path, []byte(`{"formatVersion":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.LoadCreation(); !errors.Is(err, ErrState) {
		t.Fatalf("malformed creation intent accepted: %v", err)
	}
}

func TestConcurrentCreationIntentHasOneWinner(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	csr := testCSRArtifact(t, store)
	intent := testCreation(subject, csr)
	var wait sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			results <- store.SaveCreation(intent)
		}()
	}
	wait.Wait()
	close(results)
	success, refused := 0, 0
	for err := range results {
		switch {
		case err == nil:
			success++
		case errors.Is(err, ErrRollback):
			refused++
		default:
			t.Fatalf("unexpected concurrent result: %v", err)
		}
	}
	if success != 1 || refused != 1 {
		t.Fatalf("concurrent creation results: success=%d refused=%d", success, refused)
	}
}
