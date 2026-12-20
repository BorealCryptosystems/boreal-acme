// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"testing"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
)

func TestKnownOrderOnApprovedOriginSurvivesRestartAndPromotion(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("subject key"))
	if err != nil {
		t.Fatal(err)
	}
	csr := testCSRArtifact(t, store)
	intent := testCreation(subject, csr)
	intent.AllowedOrigins = []string{"https://orders.example:8443"}
	if err := store.SaveCreation(intent); err != nil {
		t.Fatal(err)
	}
	const orderURL = "https://orders.example:8443/orders/%2Fone?cursor=%25"
	if !acmeflow.ValidApprovedResourceURL(intent.DirectoryURL, intent.AllowedOrigins, orderURL) {
		t.Fatal("pre-JWS resource validation rejected approved order")
	}
	if err := store.SaveKnownCreationOrderURL(orderURL); err != nil {
		t.Fatalf("known approved Location was not durable: %v", err)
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
	if err != nil || !exists || loaded.KnownOrderURL != orderURL ||
		len(loaded.AllowedOrigins) != 1 ||
		loaded.AllowedOrigins[0] != intent.AllowedOrigins[0] {
		t.Fatalf("known order or origin policy lost after restart: %#v, %v", loaded, err)
	}
	pending := PendingOrder{
		FormatVersion: FormatVersion, Operation: "issue",
		DirectoryURL: intent.DirectoryURL, AllowedOrigins: intent.AllowedOrigins,
		AccountURL: intent.AccountURL, OrderURL: orderURL,
		SubjectArtifact: subject, CSRArtifact: csr, CreatedAt: intent.CreatedAt,
	}
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	if err := store.ResolveCreationWithPending(); err != nil {
		t.Fatalf("approved order could not be promoted: %v", err)
	}
	if _, exists, err := store.LoadCreation(); err != nil || exists {
		t.Fatalf("resolved creation remained uncertain: %t, %v", exists, err)
	}
	if got, exists, err := store.LoadPending(); err != nil || !exists || got.OrderURL != orderURL {
		t.Fatalf("approved pending order lost: %#v, %v", got, err)
	}
}

func TestStateAndPreJWSURLValidationAgreeOnUnsafeResources(t *testing.T) {
	const directory = "https://ca.example/directory?tenant=%2Fone"
	allowed := []string{"https://orders.example:8443"}
	for _, bad := range []string{
		"https://unlisted.example/order/1",
		"http://orders.example:8443/order/1",
		"https://user@orders.example:8443/order/1",
		"https://orders.example:8443:/order/1",
		"https://orders.example:65536/order/1",
		"https://[::1/order/1",
		"https://orders.example:8443/order/%0d%0a",
		"https://orders.example:8443/order/1?x=%0d%0a",
		"https://orders.example:8443/order/1#",
		"https://orders.example:8443/order/é",
		"https://%2F.example/order/1",
		"https://%20.example/order/1",
		"https://%2E.example/order/1",
		"https://orders.example:8443/order/1?x=hello world",
	} {
		if validKnownOrderURL(directory, bad, allowed...) ||
			acmeflow.ValidApprovedResourceURL(directory, allowed, bad) {
			t.Fatalf("unsafe URL accepted by state or pre-JWS validation: %q", bad)
		}
	}
	const exact = "https://orders.example:8443/order/%2Fone?cursor=%25"
	if !validKnownOrderURL(directory, exact, allowed...) ||
		!acmeflow.ValidApprovedResourceURL(directory, allowed, exact) {
		t.Fatal("exact escaped URL was normalized or rejected")
	}
	if validStateOrigins([]string{"https://orders.example:8443/path"}) ||
		validStateOrigins([]string{"https://orders.example:8443:"}) ||
		validStateOrigins(make([]string, 17)) {
		t.Fatal("unsafe persisted origin policy accepted")
	}
}

func TestCertificateWaitAcrossApprovedOriginsSurvivesRestart(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("subject key"))
	if err != nil {
		t.Fatal(err)
	}
	csr := testCSRArtifact(t, store)
	const orderURL = "https://orders.example:8443/order/%2Fone?cursor=%25"
	const certificateURL = "https://certs.example/cert/%2Fone?format=%25"
	allowed := []string{"https://orders.example:8443", "https://certs.example"}
	pending := PendingOrder{
		FormatVersion: FormatVersion, Operation: "issue",
		DirectoryURL: "https://ca.example/directory", AllowedOrigins: allowed,
		AccountURL: "https://ca.example/account/one", OrderURL: orderURL,
		SubjectArtifact: subject, CSRArtifact: csr,
		CreatedAt: time.Unix(1_800_000_000, 0).UTC().Format(time.RFC3339),
	}
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	wait := CertificateWait{
		FormatVersion: FormatVersion, OrderURL: orderURL,
		CertificateURL: certificateURL,
		NotBefore: time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second).
			Add(time.Second).Format(time.RFC3339),
		RequiresOperator: true,
	}
	if err := store.SaveCertificateWait(wait); err != nil {
		t.Fatalf("approved cross-origin wait rejected: %v", err)
	}
	shorter := wait
	shorter.NotBefore = time.Now().UTC().Add(time.Minute).Format(time.RFC3339)
	if err := store.SaveCertificateWait(shorter); !errors.Is(err, ErrRollback) {
		t.Fatalf("cross-origin wait rolled back: %v", err)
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
	remaining, blocked, err := store.LoadCertificateWait(orderURL, certificateURL)
	if err != nil || !blocked || remaining < time.Hour {
		t.Fatalf("cross-origin wait lost after restart: %s %t %v", remaining, blocked, err)
	}
	if stored, exists, err := store.ReadCertificateWait(); err != nil || !exists ||
		stored.NotBefore != wait.NotBefore || !stored.RequiresOperator {
		t.Fatalf("operator date or wait lost: %#v %v", stored, err)
	}
	if _, _, err := store.LoadCertificateWait(orderURL,
		"https://certs.example/cert/other"); !errors.Is(err, ErrState) {
		t.Fatalf("cross-origin wait switched certificate: %v", err)
	}
	foreign := wait
	foreign.CertificateURL = "https://unlisted.example/cert/one"
	if err := store.SaveCertificateWait(foreign); !errors.Is(err, ErrState) {
		t.Fatalf("foreign certificate accepted: %v", err)
	}
}

func TestCertificateWaitOnActiveCrossOriginReceipt(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("subject key"))
	if err != nil {
		t.Fatal(err)
	}
	primary, err := store.PutArtifact("standalone", []byte("certificate"))
	if err != nil {
		t.Fatal(err)
	}
	active := testReceipt(subject, primary, 4)
	active.OrderURL = "https://orders.example:8443/order/%2Fone?cursor=%25"
	active.CertificateURL = "https://certs.example/cert/%2Fone?format=%25"
	active.AllowedOrigins = []string{"https://orders.example:8443", "https://certs.example"}
	active.AlternateURLs = []string{"https://certs.example/cert/%2Fone/relative"}
	if err := store.SaveActive(active); err != nil {
		t.Fatalf("active cross-origin receipt rejected: %v", err)
	}
	wait := CertificateWait{
		FormatVersion: FormatVersion, OrderURL: active.OrderURL,
		CertificateURL: active.CertificateURL,
		NotBefore: time.Now().UTC().Add(90 * time.Minute).Truncate(time.Second).
			Add(time.Second).Format(time.RFC3339),
	}
	if err := store.SaveCertificateWait(wait); err != nil {
		t.Fatalf("active cross-origin wait rejected: %v", err)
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
	if _, blocked, err := store.LoadCertificateWait(active.OrderURL,
		active.CertificateURL); err != nil || !blocked {
		t.Fatalf("active wait not retained after restart: %t %v", blocked, err)
	}
	if got, exists, err := store.LoadActive(); err != nil || !exists ||
		got.OrderURL != active.OrderURL || got.CertificateURL != active.CertificateURL {
		t.Fatalf("active receipt lost across restart: %#v %v", got, err)
	}
}
