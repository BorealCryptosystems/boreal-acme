// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mtcverify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

func TestPolicyExpiryUsesExactInstant(t *testing.T) {
	expiresAt := int64(1_800_000_000)
	if !policyActiveAt(expiresAt,
		time.Unix(expiresAt, 0).Add(-time.Nanosecond)) {
		t.Fatal("policy rejected before expiration")
	}
	for _, now := range []time.Time{
		time.Unix(expiresAt, 0),
		time.Unix(expiresAt, 0).Add(time.Nanosecond),
	} {
		if policyActiveAt(expiresAt, now) {
			t.Fatal("expired policy accepted")
		}
	}
}

func TestBundleVerifiesOptionalPropertiesAndExactCAChain(t *testing.T) {
	id := []byte{0x81, 0xfd, 0x59, 0x01}
	properties, err := transport.CertificatePropertiesPEM(id, nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{4, 5, 6}})
	trust := certificate.Trust{
		Mode: certificate.TrustPKIX, CACertificateDER: []byte{4, 5, 6},
		Limits: certificate.Limits{MaxCertificateBytes: 16},
	}
	valid := bytes.Join([][]byte{properties, leaf, ca}, nil)
	if der, err := parseBundle(valid, trust, id); err != nil ||
		!bytes.Equal(der, []byte{1, 2, 3}) {
		t.Fatalf("valid structure rejected: %v", err)
	}
	withoutProperties := bytes.Join([][]byte{leaf, ca}, nil)
	if der, err := parseBundle(withoutProperties, trust, id); err != nil ||
		!bytes.Equal(der, []byte{1, 2, 3}) {
		t.Fatalf("independently verifiable chain without SHOULD properties rejected: %v", err)
	}
	wrongProperties, err := transport.CertificatePropertiesPEM([]byte{9, 9}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{
		bytes.Join([][]byte{wrongProperties, leaf, ca}, nil),
		bytes.Join([][]byte{properties, leaf}, nil),
		bytes.Join([][]byte{properties, leaf, leaf}, nil),
		bytes.Join([][]byte{valid, ca}, nil),
		append(bytes.Clone(valid), []byte("foreign")...),
	} {
		if _, err := parseBundle(input, trust, id); !errors.Is(err, ErrVerify) {
			t.Fatalf("invalid MTC chain accepted: %v", err)
		}
	}
}

func TestRelativePropertiesAreOptionalButSuppliedValuesAreBound(t *testing.T) {
	id := []byte{1, 2, 3}
	groups := [][]byte{{4, 5}}
	checks := 0
	verify := func(gotID []byte, gotGroups [][]byte) error {
		checks++
		if bytes.Equal(gotID, id) && len(gotGroups) == 1 &&
			bytes.Equal(gotGroups[0], groups[0]) {
			return nil
		}
		return ErrVerify
	}
	if !relativePropertiesValid(nil, nil, id, verify) ||
		!relativePropertiesValid(id, nil, id, verify) ||
		checks != 0 {
		t.Fatal("optional properties caused a group check")
	}
	if !relativePropertiesValid(id, groups, id, verify) || checks != 1 {
		t.Fatal("correct supplied groups rejected")
	}
	for _, tc := range []struct {
		anchor []byte
		groups [][]byte
	}{
		{[]byte{9}, nil},
		{nil, groups},
		{id, [][]byte{{9}}},
	} {
		if relativePropertiesValid(tc.anchor, tc.groups, id, verify) {
			t.Fatal("inconsistent supplied properties accepted")
		}
	}
}

func TestGenericCARequiresSubscriberHostnameAndKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"subscriber.example.test"},
	}
	encoded, err := x509.CreateCertificate(rand.Reader, template, template,
		key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !matchesIdentity(leaf, key, "subscriber.example.test") ||
		matchesIdentity(leaf, key, "other.example.test") {
		t.Fatal("generic policy bypassed the exact subscriber name")
	}
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if matchesIdentity(leaf, wrongKey, "subscriber.example.test") {
		t.Fatal("wrong subject key accepted")
	}
}

func TestEmissionRejectsInvalidSerial(t *testing.T) {
	for _, leaf := range []*x509.Certificate{
		nil,
		{},
		{SerialNumber: big.NewInt(1), RawTBSCertificate: []byte{1}},
		{SerialNumber: big.NewInt(-1), RawTBSCertificate: []byte{1}},
		{SerialNumber: new(big.Int).Lsh(big.NewInt(1), 64),
			RawTBSCertificate: []byte{1}},
	} {
		if _, _, _, _, err := emission(leaf); !errors.Is(err, ErrVerify) {
			t.Fatalf("invalid issuance accepted: %#v", leaf)
		}
	}
}
