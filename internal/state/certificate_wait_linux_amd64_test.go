// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"testing"
	"time"
)

func TestCertificateWaitSurvivesRestartWithoutEarlyRetry(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("subject key"))
	if err != nil {
		t.Fatal(err)
	}
	csr := testCSRArtifact(t, store)
	pending := PendingOrder{
		FormatVersion: FormatVersion, Operation: "issue",
		DirectoryURL:    "https://ca.example/directory",
		AccountURL:      "https://ca.example/account/one",
		OrderURL:        "https://ca.example/order/%7Eone?cursor=2",
		SubjectArtifact: subject, CSRArtifact: csr,
		CreatedAt: time.Unix(1_800_000_000, 0).UTC().Format(time.RFC3339),
	}
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	certificateURL := "https://ca.example/certificate/%7Eone?view=standalone"
	wait := CertificateWait{
		FormatVersion: FormatVersion, OrderURL: pending.OrderURL,
		CertificateURL: certificateURL,
		NotBefore: time.Now().UTC().Add(2 * time.Hour).
			Truncate(time.Second).Add(time.Second).Format(time.RFC3339),
		RequiresOperator: true,
	}
	if err := store.SaveCertificateWait(wait); err != nil {
		t.Fatal(err)
	}
	shorter := wait
	shorter.NotBefore = time.Now().UTC().Add(time.Second).Format(time.RFC3339)
	if err := store.SaveCertificateWait(shorter); !errors.Is(err, ErrRollback) {
		t.Fatalf("server wait shortened: %v", err)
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
	remaining, blocked, err := store.LoadCertificateWait(pending.OrderURL, certificateURL)
	if err != nil || !blocked || remaining < time.Hour {
		t.Fatalf("certificate GET unblocked early: %v, %t, %v", remaining, blocked, err)
	}
	stored, exists, err := store.ReadCertificateWait()
	if err != nil || !exists || !stored.RequiresOperator || stored.NotBefore != wait.NotBefore {
		t.Fatalf("operator limit or exact date lost across restart: %#v, %v", stored, err)
	}
	if _, _, err := store.LoadCertificateWait(pending.OrderURL,
		"https://ca.example/certificate/other"); !errors.Is(err, ErrState) {
		t.Fatalf("wait switched to another certificate: %v", err)
	}
}

func TestCertificateWaitExpiresAndRejectsForeignURL(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("subject key"))
	if err != nil {
		t.Fatal(err)
	}
	csr := testCSRArtifact(t, store)
	pending := PendingOrder{
		FormatVersion: FormatVersion, Operation: "issue",
		DirectoryURL:    "https://ca.example/directory",
		AccountURL:      "https://ca.example/account/one",
		OrderURL:        "https://ca.example/order/one",
		SubjectArtifact: subject, CSRArtifact: csr,
		CreatedAt: time.Unix(1_800_000_000, 0).UTC().Format(time.RFC3339),
	}
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	wait := CertificateWait{
		FormatVersion: FormatVersion, OrderURL: pending.OrderURL,
		CertificateURL: "https://foreign.example/certificate/one",
		NotBefore:      time.Now().UTC().Add(-time.Second).Format(time.RFC3339),
	}
	if err := store.SaveCertificateWait(wait); !errors.Is(err, ErrState) {
		t.Fatalf("foreign certificate URL accepted: %v", err)
	}
	wait.CertificateURL = "https://ca.example/certificate/one"
	if err := store.SaveCertificateWait(wait); err != nil {
		t.Fatal(err)
	}
	if _, blocked, err := store.LoadCertificateWait(pending.OrderURL,
		wait.CertificateURL); err != nil || blocked {
		t.Fatalf("expired retry was not released: %t, %v", blocked, err)
	}
	if _, blocked, err := store.LoadCertificateWait(pending.OrderURL,
		"https://ca.example/certificate/next"); err != nil || blocked {
		t.Fatalf("expired wait blocked next certificate URL: %t, %v", blocked, err)
	}
}
