// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close CLI state: %v", err)
		}
	})
	return store
}

func testDigest(value byte) string {
	return hex.EncodeToString(bytes.Repeat([]byte{value}, 32))
}

func testCSRArtifact(t *testing.T, store *Store) string {
	t.Helper()
	name, err := store.PutArtifact("csr", []byte("signed csr"))
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func testReceipt(subject, primary string, index uint64) Receipt {
	return Receipt{
		FormatVersion: FormatVersion, Stage: Standalone,
		LogNumber: 3, Index: index,
		Serial:    strconv.FormatUint(3<<48|index, 10),
		TBSDigest: testDigest(1), PolicyDigest: testDigest(2),
		DirectoryURL:    "https://ca.example/acme/mtc/directory",
		AccountURL:      "https://ca.example/acme/mtc/account/1",
		OrderURL:        "https://ca.example/acme/mtc/order/1",
		CertificateURL:  "https://ca.example/acme/mtc/certificate/1",
		SubjectArtifact: subject, PrimaryArtifact: primary,
		ServerGeneration: testDigest(3),
		UpdatedAt:        time.Unix(1_800_000_000, 0).UTC().Format(time.RFC3339),
	}
}

func TestProtectedOrderAndMonotonicActiveReceipt(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("subject-secret"))
	if err != nil {
		t.Fatal(err)
	}
	primary, err := store.PutArtifact("standalone", []byte("standalone"))
	if err != nil {
		t.Fatal(err)
	}
	pending := PendingOrder{
		FormatVersion:   FormatVersion,
		Operation:       "issue",
		DirectoryURL:    "https://ca.example/acme/mtc/directory",
		AccountURL:      "https://ca.example/acme/mtc/account/1",
		OrderURL:        "https://ca.example/acme/mtc/order/1",
		SubjectArtifact: subject,
		CSRArtifact:     testCSRArtifact(t, store),
		CreatedAt:       time.Unix(1_800_000_000, 0).UTC().Format(time.RFC3339),
	}
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	other := pending
	other.OrderURL = "https://ca.example/acme/mtc/order/2"
	if err := store.SavePending(other); !errors.Is(err, ErrRollback) {
		t.Fatalf("outstanding order replaced: %v", err)
	}
	receipt := testReceipt(subject, primary, 7)
	receipt.AlternateURLs = []string{
		"https://ca.example/acme/mtc/alternate/one",
		"https://ca.example/acme/mtc/alternate/two",
	}
	if err := store.SaveActive(receipt); err != nil {
		t.Fatal(err)
	}
	if loaded, exists, err := store.LoadActive(); err != nil || !exists ||
		loaded.Serial != receipt.Serial ||
		len(loaded.AlternateURLs) != 2 {
		t.Fatalf("active receipt not recovered: %v, %v", exists, err)
	}
	if err := store.ClearPending(pending.OrderURL); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := store.LoadPending(); err != nil || exists {
		t.Fatalf("completed pending order remained: %v, %v", exists, err)
	}
	relative, err := store.PutArtifact("relative", []byte("relative"))
	if err != nil {
		t.Fatal(err)
	}
	attached := receipt
	attached.Stage = Relative
	attached.RelativeArtifact = relative
	attached.LandmarkID = "pinned-landmark"
	attached.ServerGeneration = testDigest(4)
	if err := store.SaveActive(attached); err != nil {
		t.Fatalf("relative upgrade refused: %v", err)
	}
	if err := store.SaveActive(receipt); !errors.Is(err, ErrRollback) {
		t.Fatalf("relative downgraded: %v", err)
	}
}

func TestAlternateURLsRefuseDuplicateOrUnboundedList(t *testing.T) {
	if !validAlternateURLs(nil) || !validAlternateURLs([]string{"one", "two"}) ||
		validAlternateURLs([]string{"one", "one"}) ||
		validAlternateURLs([]string{""}) ||
		validAlternateURLs([]string{string(bytes.Repeat([]byte("a"), 2049))}) {
		t.Fatal("invalid alternate URL list bound")
	}
	tooMany := []string{
		"1", "2", "3", "4", "5", "6", "7", "8", "9",
		"10", "11", "12", "13", "14", "15", "16", "17",
	}
	if !validAlternateURLs(tooMany[:16]) || validAlternateURLs(tooMany) {
		t.Fatal("too many alternate URLs accepted")
	}
}

func TestPreviousStateVersionIsNotAbsorbed(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	primary, err := store.PutArtifact("standalone", []byte("certificate"))
	if err != nil {
		t.Fatal(err)
	}
	old := testReceipt(subject, primary, 1)
	old.FormatVersion = 1
	encoded, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.root.Name(), "active.json"), encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.LoadActive(); !errors.Is(err, ErrState) {
		t.Fatalf("previous state version silently absorbed: %v", err)
	}
}

func TestArtifactTamperingAndSymlinkFailClosed(t *testing.T) {
	store := testStore(t)
	name, err := store.PutArtifact("subject", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(store.root.Name(), name)
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadArtifact(name); !errors.Is(err, ErrState) {
		t.Fatalf("changed subject artifact accepted: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("account-key", path); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadArtifact(name); err == nil {
		t.Fatal("symlinked artifact accepted")
	}
}

func TestLifecyclePendingBindsOldAndNewKeys(t *testing.T) {
	store := testStore(t)
	oldKey, err := store.PutArtifact("subject", []byte("old key"))
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := store.PutArtifact("subject", []byte("new key"))
	if err != nil {
		t.Fatal(err)
	}
	primary, err := store.PutArtifact("standalone", []byte("old cert"))
	if err != nil {
		t.Fatal(err)
	}
	receipt := testReceipt(oldKey, primary, 7)
	if err := store.SaveActive(receipt); err != nil {
		t.Fatal(err)
	}
	pending := PendingOrder{
		FormatVersion: FormatVersion, Operation: "renew",
		DirectoryURL: receipt.DirectoryURL, AccountURL: receipt.AccountURL,
		OrderURL:        "https://ca.example/acme/mtc/order/2",
		SubjectArtifact: oldKey, CSRArtifact: testCSRArtifact(t, store),
		PreviousSerial:          receipt.Serial,
		PreviousSubjectArtifact: oldKey, PreviousPrimaryArtifact: primary,
		CreatedAt: time.Unix(1_800_000_000, 0).UTC().Format(time.RFC3339),
	}
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	if err := store.ClearPending(pending.OrderURL); err != nil {
		t.Fatal(err)
	}
	pending.Replaces = "AQID.AQ"
	if err := store.SavePending(pending); err != nil {
		t.Fatalf("canonical ARI replacement rejected: %v", err)
	}
	loadedARI, exists, err := store.LoadPending()
	if err != nil || !exists || loadedARI.Replaces != pending.Replaces {
		t.Fatalf("ARI replacement lost on resume: %v", err)
	}
	if err := store.ClearPending(pending.OrderURL); err != nil {
		t.Fatal(err)
	}
	pending.Replaces = "AQID.AQ=="
	if err := store.SavePending(pending); !errors.Is(err, ErrState) {
		t.Fatalf("noncanonical ARI replacement accepted: %v", err)
	}
	pending.Replaces = ""
	pending.Operation = "rekey"
	if err := store.SavePending(pending); !errors.Is(err, ErrState) {
		t.Fatalf("rekey with old key accepted: %v", err)
	}
	pending.SubjectArtifact = newKey
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	loaded, exists, err := store.LoadPending()
	if err != nil || !exists || loaded.PreviousSerial != receipt.Serial ||
		loaded.SubjectArtifact != newKey {
		t.Fatalf("rekey binding lost: %v", err)
	}
}
