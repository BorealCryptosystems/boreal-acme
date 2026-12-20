// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"testing"
	"time"
)

func TestFinalizeIntentRequiresKnownPendingAndExplicitClear(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	csr := testCSRArtifact(t, store)
	pending := PendingOrder{
		FormatVersion:   FormatVersion,
		Operation:       "issue",
		DirectoryURL:    "https://ca.example/directory",
		AccountURL:      "https://ca.example/account/1",
		OrderURL:        "https://ca.example/order/1",
		SubjectArtifact: subject,
		CSRArtifact:     csr,
		CreatedAt:       time.Unix(1_800_000_000, 0).UTC().Format(time.RFC3339),
	}
	intent := FinalizeIntent{
		FormatVersion: FormatVersion,
		AccountURL:    pending.AccountURL,
		OrderURL:      pending.OrderURL,
		FinalizeURL:   "https://ca.example/finalize/1",
		CSRArtifact:   csr,
		CreatedAt:     pending.CreatedAt,
	}
	if err := store.SaveFinalize(intent); !errors.Is(err, ErrState) {
		t.Fatalf("finalize without pending accepted: %v", err)
	}
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	other := intent
	other.OrderURL = "https://ca.example/order/2"
	if err := store.SaveFinalize(other); !errors.Is(err, ErrState) {
		t.Fatalf("finalize of foreign order accepted: %v", err)
	}
	if err := store.SaveFinalize(intent); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveFinalize(intent); !errors.Is(err, ErrRollback) {
		t.Fatalf("duplicate finalize marker accepted: %v", err)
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
	if loaded, exists, err := store.LoadFinalize(); err != nil || !exists || loaded != intent {
		t.Fatalf("finalize intent not durable: %v %v", exists, err)
	}
	if err := store.ClearFinalizeForValidOrder(other.OrderURL, csr); !errors.Is(err, ErrState) {
		t.Fatalf("foreign order cleared marker: %v", err)
	}
	if err := store.ClearFinalizeForValidOrder(intent.OrderURL, "csr-"+testDigest(9)); !errors.Is(err, ErrState) {
		t.Fatalf("foreign CSR cleared marker: %v", err)
	}
	if err := store.ClearFinalizeForValidOrder(intent.OrderURL, csr); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := store.LoadFinalize(); err != nil || exists {
		t.Fatalf("valid order left finalize marker: %v %v", exists, err)
	}
}
