//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package genericstate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRotationKeepsBothKeysUntilDurablePromotion(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := []byte("old-private-key")
	newKey := []byte("new-private-key")
	if err := store.CreateKey(oldKey); err != nil {
		t.Fatal(err)
	}
	record := Record{
		FormatVersion: 1, DirectoryURL: "https://ca.example/directory",
		AccountURL: "https://ca.example/account/1", KeyDigest: DigestKey(oldKey),
		Phase: Active,
	}
	if err := store.SaveRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateCandidateKey(record, newKey); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateCandidateKey(record, []byte("other")); err == nil {
		t.Fatal("existing candidate key was overwritten")
	}
	record.FormatVersion = 2
	record.ActiveKeySlot = "primary"
	record.CandidateDigest = DigestKey(newKey)
	record.Phase = RotationUncertain
	if err := store.SaveRecord(record); err != nil {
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
	record, err = store.ReadRecord()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := store.ReadSelectedKey(record)
	if err != nil || string(selected) != string(oldKey) {
		t.Fatal("old key was lost before promotion", err)
	}
	clear(selected)
	candidate, err := store.ReadCandidateKey(record)
	if err != nil || string(candidate) != string(newKey) {
		t.Fatal("candidate key was lost before promotion", err)
	}
	clear(candidate)
	record.KeyDigest, record.CandidateDigest = record.CandidateDigest, record.KeyDigest
	record.ActiveKeySlot = "secondary"
	record.Phase = RotationCleanup
	if err := store.SaveRecord(record); err != nil {
		t.Fatal(err)
	}
	selected, err = store.ReadSelectedKey(record)
	if err != nil || string(selected) != string(newKey) {
		t.Fatal("durable slot pointer did not select the new key", err)
	}
	clear(selected)
	if err := store.RemoveInactiveKey(record); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveInactiveKey(record); err != nil {
		t.Fatal("cleanup was not idempotent", err)
	}
	if _, err := store.ReadKey(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old key still exists after confirmed cleanup")
	}
	record.CandidateDigest = ""
	record.Phase = Active
	if err := store.SaveRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateCandidateKey(record, []byte("third-private-key")); err != nil {
		t.Fatal("second rotation could not use the free slot", err)
	}
}

func TestRotationRejectsWrongDigestAndForeignProfile(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	record := Record{
		FormatVersion: 2, DirectoryURL: "https://ca.example/directory",
		AccountURL: "https://ca.example/account/1", KeyDigest: DigestKey([]byte("old")),
		Phase: RotationUncertain, ActiveKeySlot: "primary",
		CandidateDigest: DigestKey([]byte("new")),
	}
	if err := store.CreateKey([]byte("old")); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, secondaryKeyName), []byte("wrong"), 0600); err != nil {
		t.Fatal(err)
	}
	if key, err := store.ReadCandidateKey(record); err == nil || key != nil {
		t.Fatal("wrong candidate digest was accepted")
	}
	record.CandidateDigest = record.KeyDigest
	if err := store.SaveRecord(record); err == nil {
		t.Fatal("same old and new digest was accepted")
	}
	mtcRoot := t.TempDir()
	if err := os.Chmod(mtcRoot, 0700); err != nil {
		t.Fatal(err)
	}
	mtcStore, err := OpenMTCAccount(mtcRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer mtcStore.Close()
	record.CandidateDigest = DigestKey([]byte("new"))
	if err := mtcStore.SaveRecord(record); err == nil {
		t.Fatal("generic rotation record entered the MTC account store")
	}
}

func TestRotationOnlyClearsCandidateWithoutDurableIntent(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	oldKey := []byte("old-private-key")
	newKey := []byte("new-private-key")
	if err := store.CreateKey(oldKey); err != nil {
		t.Fatal(err)
	}
	record := Record{
		FormatVersion: 1, DirectoryURL: "https://ca.example/directory",
		AccountURL: "https://ca.example/account/1", KeyDigest: DigestKey(oldKey),
		Phase: Active,
	}
	if err := store.SaveRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateCandidateKey(record, newKey); err != nil {
		t.Fatal(err)
	}
	if err := store.ClearUnreferencedCandidate(record); err != nil {
		t.Fatal(err)
	}
	if _, err := store.read(secondaryKeyName, maxKeyBytes); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphan candidate was not removed")
	}
	if err := store.CreateCandidateKey(record, newKey); err != nil {
		t.Fatal(err)
	}
	record.FormatVersion = 2
	record.ActiveKeySlot = "primary"
	record.CandidateDigest = DigestKey(newKey)
	record.Phase = RotationUncertain
	if err := store.SaveRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := store.ClearUnreferencedCandidate(record); err == nil {
		t.Fatal("candidate with durable uncertain intent was removed")
	}
	if candidate, err := store.ReadCandidateKey(record); err != nil || string(candidate) != string(newKey) {
		t.Fatal("durable candidate was lost", err)
	} else {
		clear(candidate)
	}
}
