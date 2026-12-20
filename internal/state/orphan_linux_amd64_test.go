// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPreOrderArtifactCleanupPreservesDurableReferences(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("new subject key"))
	if err != nil {
		t.Fatal(err)
	}
	csr := testCSRArtifact(t, store)
	if err := store.PruneUnreferencedIssueArtifacts("../account-key"); !errors.Is(err, ErrState) {
		t.Fatalf("unsafe artifact name accepted: %v", err)
	}
	if err := store.SaveCreation(CreationIntent{
		FormatVersion: FormatVersion, Operation: "issue",
		DirectoryURL:    "https://ca.example/directory",
		AccountURL:      "https://ca.example/account/1",
		SubjectArtifact: subject, CSRArtifact: csr,
		CSRDigest:     strings.TrimPrefix(csr, "csr-"),
		RequestDigest: testDigest(3),
		CreatedAt:     time.Unix(1_800_000_000, 0).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.PruneUnreferencedIssueArtifacts(subject, csr); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{subject, csr} {
		if _, err := store.ReadArtifact(name); err != nil {
			t.Fatalf("durable artifact deleted: %v", err)
		}
	}
}

func TestPreOrderArtifactCleanupRemovesOnlyUnreferenced(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("new subject key"))
	if err != nil {
		t.Fatal(err)
	}
	csr := testCSRArtifact(t, store)
	if err := store.PruneUnreferencedIssueArtifacts(subject, csr); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{subject, csr} {
		if _, err := store.ReadArtifact(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("orphan still present or unexpected error: %v", err)
		}
	}
}
