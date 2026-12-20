// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func TestCreationRecordRejectsUnknownAndDuplicateFields(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("subject"))
	if err != nil {
		t.Fatal(err)
	}
	csr := testCSRArtifact(t, store)
	if err := store.SaveCreation(testCreation(subject, csr)); err != nil {
		t.Fatal(err)
	}
	path := store.path("creation.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range [][]byte{
		[]byte(`,"unknown":true}`),
		[]byte(`,"formatVersion":2}`),
	} {
		altered := append(bytes.Clone(original[:len(original)-1]), suffix...)
		if err := os.WriteFile(path, altered, 0600); err != nil {
			t.Fatal(err)
		}
		if _, exists, err := store.LoadCreation(); !errors.Is(err, ErrState) || exists {
			t.Fatalf("noncanonical state accepted: %v, %v", exists, err)
		}
	}
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := store.LoadCreation(); err != nil || !exists {
		t.Fatalf("canonical state rejected: %v, %v", exists, err)
	}
}
