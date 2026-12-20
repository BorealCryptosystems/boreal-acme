// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package account

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestAccountKeyRoundTrip(t *testing.T) {
	encoded, original, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	parsed, err := Parse(encoded)
	if err != nil || !original.Key.(*ecdsa.PrivateKey).Equal(parsed.Key) {
		t.Fatal("account key changed", err)
	}
	if _, err := Parse(append(encoded, encoded...)); err == nil {
		t.Fatal("accepted multiple keys")
	}
}

func TestRejectOtherAccountCurve(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(pem.EncodeToMemory(&pem.Block{
		Type: "PRIVATE KEY", Bytes: der,
	})); err == nil {
		t.Fatal("accepted non-ES256 account key")
	}
}
