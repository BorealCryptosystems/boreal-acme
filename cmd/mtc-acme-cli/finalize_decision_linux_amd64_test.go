// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/x509"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

func TestFinalizeDecisionBindsReadyRetryToDurableMarker(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	subject, err := store.PutArtifact("subject", []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	csrDER := []byte("exact CSR")
	csr, err := store.PutArtifact("csr", csrDER)
	if err != nil {
		t.Fatal(err)
	}
	const accountURL = "https://ca.example/account/1"
	const orderURL = "https://ca.example/order/1"
	const finalizeURL = "https://ca.example/finalize/1"
	if err := store.SavePending(state.PendingOrder{
		FormatVersion:   state.FormatVersion,
		Operation:       "issue",
		DirectoryURL:    "https://ca.example/directory",
		AccountURL:      accountURL,
		OrderURL:        orderURL,
		SubjectArtifact: subject,
		CSRArtifact:     csr,
		CreatedAt:       time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if status, err := localMTCOrderStatus(store); err != nil ||
		status.Phase != "known-pending" || status.OrderURL != orderURL {
		t.Fatalf("known order not inspectable: %#v %v", status, err)
	}
	request := &x509.CertificateRequest{Raw: csrDER}
	if err := prepareFinalize(store, true, accountURL, orderURL,
		finalizeURL, csr, csrDER, request); !errors.Is(err, acmeflow.ErrFinalizeUncertain) {
		t.Fatalf("confirmation without marker accepted: %v", err)
	}
	if err := prepareFinalize(store, false, accountURL, orderURL,
		finalizeURL, csr, csrDER, request); err != nil {
		t.Fatal(err)
	}
	if status, err := localMTCOrderStatus(store); err != nil ||
		status.Phase != "finalize-uncertain" || status.OrderURL != orderURL ||
		status.MarkedAt == "" {
		t.Fatalf("uncertain finalization not inspectable: %#v %v", status, err)
	}
	for _, tc := range []struct {
		confirm                            bool
		account, order, endpoint, artifact string
		request                            *x509.CertificateRequest
	}{
		{account: accountURL, order: orderURL, endpoint: finalizeURL, artifact: csr, request: request},
		{confirm: true, account: "https://ca.example/account/other", order: orderURL, endpoint: finalizeURL, artifact: csr, request: request},
		{confirm: true, account: accountURL, order: "https://ca.example/order/other", endpoint: finalizeURL, artifact: csr, request: request},
		{confirm: true, account: accountURL, order: orderURL, endpoint: "https://ca.example/finalize/other", artifact: csr, request: request},
		{confirm: true, account: accountURL, order: orderURL, endpoint: finalizeURL, artifact: "csr-other", request: request},
		{confirm: true, account: accountURL, order: orderURL, endpoint: finalizeURL, artifact: csr,
			request: &x509.CertificateRequest{Raw: []byte("different")}},
	} {
		if err := prepareFinalize(store, tc.confirm, tc.account, tc.order,
			tc.endpoint, tc.artifact, csrDER, tc.request); !errors.Is(err, acmeflow.ErrFinalizeUncertain) {
			t.Fatalf("mismatched finalize retry accepted: %v", err)
		}
	}
	if err := prepareFinalize(store, true, accountURL, orderURL,
		finalizeURL, csr, csrDER, request); err != nil {
		t.Fatalf("exact explicit retry refused: %v", err)
	}
}
