// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package subject

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestGenerateAndReload(t *testing.T) {
	encoded, request, err := Generate("www.example.org")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	key, err := Parse(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if request.CheckSignature() != nil ||
		request.DNSNames[0] != "www.example.org" {
		t.Fatal("generated CSR is invalid")
	}
	resume, err := Request(key, "www.example.org")
	if err != nil || resume.CheckSignature() != nil {
		t.Fatal("cannot resume subject key", err)
	}
}

func TestRejectOtherAlgorithmAndMalformedKey(t *testing.T) {
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Request(other, "www.example.org"); err == nil {
		t.Fatal("accepted weaker key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(pem.EncodeToMemory(&pem.Block{
		Type: "PRIVATE KEY", Bytes: der,
	})); err == nil {
		t.Fatal("accepted weaker encoded key")
	}
	if _, err := Parse([]byte("-----BEGIN PRIVATE KEY-----\n")); err == nil {
		t.Fatal("accepted truncated key")
	}
	key, _, err := Generate("www.example.org")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if _, err := Parse(append(bytes.Clone(key), key...)); err == nil {
		t.Fatal("accepted multiple key blocks")
	}
}

func TestRejectUnboundedOrInvalidName(t *testing.T) {
	for _, domain := range []string{"", "*.example.org", "UPPER.example.org",
		"example.org:443", "a..example.org", "-x.example.org"} {
		if _, _, err := Generate(domain); err == nil {
			t.Fatalf("accepted domain %q", domain)
		}
	}
	if _, err := Parse(bytes.Repeat([]byte{'x'}, MaxKeyBytes+1)); err == nil {
		t.Fatal("accepted oversized key")
	}
}
