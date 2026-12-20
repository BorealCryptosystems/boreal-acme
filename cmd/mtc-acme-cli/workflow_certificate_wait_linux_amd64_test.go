// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

func TestPendingStandaloneWaitBlocksNetworkAfterRestart(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := store.PutArtifact("subject", []byte("subject key"))
	if err != nil {
		t.Fatal(err)
	}
	csr, err := store.PutArtifact("csr", []byte("signed csr"))
	if err != nil {
		t.Fatal(err)
	}
	orderURL := "https://orders.example:8443/order/%7Eone?cursor=%2F"
	certificateURL := "https://certs.example/certificate/%7Eone?view=%25"
	if err := store.SavePending(state.PendingOrder{
		FormatVersion: state.FormatVersion, Operation: "issue",
		DirectoryURL:   "https://ca.example/directory",
		AllowedOrigins: []string{"https://orders.example:8443", "https://certs.example"},
		AccountURL:     "https://ca.example/account/one",
		OrderURL:       orderURL, SubjectArtifact: subject,
		CSRArtifact: csr,
		CreatedAt:   time.Unix(1_800_000_000, 0).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	w := &workflow{state: store, limits: durations{maxRetryAfter: time.Hour}}
	if err := w.persistPendingCertificateWait(orderURL, certificateURL,
		certificateURL, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := w.recordCertificateWait(orderURL, certificateURL, 0); !errors.Is(err, errWorkflow) {
		t.Fatalf("invalid retry delay accepted: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = state.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w.state = store
	_, delay, err := w.fetchStandaloneAfterWait(context.Background(),
		orderURL, certificateURL)
	if !errors.Is(err, errRetryAfterLimit) || delay < time.Hour ||
		strings.Contains(err.Error(), certificateURL) {
		t.Fatalf("operator wait did not block GET after restart: %v, %v", delay, err)
	}
	status, err := localMTCOrderStatus(store)
	if err != nil || !status.RequiresOperatorAction || status.CertificateRetryNotBefore == "" {
		t.Fatalf("operator date hidden from order status: %#v, %v", status, err)
	}
	if _, _, err := w.fetchStandaloneAfterWait(context.Background(), orderURL,
		"https://certs.example/certificate/other"); !errors.Is(err, errCertificateWaitPersistence) || !watchRequiresOperator(err) {
		t.Fatalf("mismatched wait would be retried: %v", err)
	}
}

func TestPending202PersistenceFailureStopsWatcher(t *testing.T) {
	store := stateTestStoreWithoutOrder(t)
	defer store.Close()
	w := &workflow{state: store, limits: durations{maxRetryAfter: time.Hour}}
	const orderURL = "https://ca.example/order/one"
	const certificateURL = "https://ca.example/certificate/one"
	err := w.persistPendingCertificateWait(orderURL, certificateURL,
		certificateURL, 30*time.Minute)
	if !errors.Is(err, errCertificateWaitPersistence) ||
		!watchRequiresOperator(err) {
		t.Fatalf("failed 202 persistence would be retried: %v", err)
	}
	if _, exists, err := store.ReadCertificateWait(); err != nil || exists {
		t.Fatalf("failed 202 persistence fabricated an accepted wait: %t %v", exists, err)
	}
	if err := w.persistPendingCertificateWait(orderURL, certificateURL,
		"https://other.example/cert/one", time.Minute); !errors.Is(err, errCertificateWaitPersistence) {
		t.Fatalf("wrong 202 target accepted: %v", err)
	}
}

func stateTestStoreWithoutOrder(t *testing.T) *state.Store {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	return store
}
