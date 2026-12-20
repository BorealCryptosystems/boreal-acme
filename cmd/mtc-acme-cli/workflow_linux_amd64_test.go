// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

func TestPendingReplacementMatchesVerifiedPreviousCertificate(t *testing.T) {
	previous := &x509.Certificate{AuthorityKeyId: []byte{1}, SerialNumber: big.NewInt(1)}
	if !pendingMatchesPrevious("", previous) ||
		!pendingMatchesPrevious("AQ.AQ", previous) ||
		pendingMatchesPrevious("Ag.AQ", previous) ||
		pendingMatchesPrevious("AQ.Ag", previous) ||
		pendingMatchesPrevious("AQ.AQ", nil) {
		t.Fatal("pending replacement was not bound to the previous certificate")
	}
}

func TestRenewalInfoRefusesMissingActiveState(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := &workflow{state: store}
	if _, err := w.renewalInfo(context.Background()); !errors.Is(err, errWorkflow) {
		t.Fatalf("renewal-info without active certificate = %v", err)
	}
}

func TestControlByteFieldsUseCanonicalBase64URL(t *testing.T) {
	for _, payload := range [][]byte{
		{0xfb},
		{0xff, 0xfe},
		{0xfb, 0xff, 0xfe, 0x01},
		[]byte("-----BEGIN PRIVATE KEY-----\nMTC\n-----END PRIVATE KEY-----\n"),
	} {
		encoded := encodeControlBytes(payload)
		if strings.ContainsAny(encoded, "+/=") ||
			encoded != base64.RawURLEncoding.EncodeToString(payload) {
			t.Fatalf("noncanonical control payload: %q", encoded)
		}
		decoded, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil || !bytes.Equal(decoded, payload) {
			t.Fatalf("control payload changed: %v", err)
		}
	}
}
