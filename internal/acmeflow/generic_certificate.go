// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acmeflow

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/boreal-acme/internal/dnsidentity"
)

var ErrGenericCertificate = errors.New("generic ACME certificate does not match the order or trust policy")

// GenericCSRIdentifiers derives the exact DNS identifiers bound by a signed
// CSR. The order and the final certificate must contain this same set.
func GenericCSRIdentifiers(csr *x509.CertificateRequest) ([]acme.Identifier, error) {
	names, err := dnsidentity.CSRNames(csr)
	if err != nil {
		return nil, ErrGenericCertificate
	}
	identifiers := make([]acme.Identifier, 0, len(names))
	for _, name := range names {
		identifiers = append(identifiers, acme.Identifier{
			Type: acme.DNS, Value: name,
		})
	}
	return identifiers, nil
}

func MatchGenericOrderIdentifiers(order *acme.Order,
	expected []acme.Identifier,
) error {
	if order == nil || len(expected) == 0 ||
		len(order.Identifiers) != len(expected) {
		return ErrGenericCertificate
	}
	seen := make(map[string]bool, len(expected))
	for _, identifier := range expected {
		if identifier.Type != acme.DNS ||
			!dnsidentity.ValidName(identifier.Value) ||
			seen[identifier.Value] {
			return ErrGenericCertificate
		}
		seen[identifier.Value] = true
	}
	for _, identifier := range order.Identifiers {
		name, valid := dnsidentity.CanonicalResponseName(identifier.Value)
		if identifier.Type != acme.DNS || !valid || !seen[name] {
			return ErrGenericCertificate
		}
		delete(seen, name)
	}
	if len(seen) != 0 {
		return ErrGenericCertificate
	}
	return nil
}

// GenericChallengeProof returns the published value for HTTP-01 or DNS-01.
// The caller must verify that the challenge belongs to the selected authz.
func GenericChallengeProof(challenge *acme.Challenge,
	accountKey *jose.JSONWebKey,
) (string, string, error) {
	if challenge == nil || accountKey == nil ||
		len(challenge.Token) == 0 || len(challenge.Token) > 256 {
		return "", "", ErrOrder
	}
	for _, character := range challenge.Token {
		if character != '-' && character != '_' &&
			(character < 'a' || character > 'z') &&
			(character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') {
			return "", "", ErrOrder
		}
	}
	decodedToken, err := base64.RawURLEncoding.DecodeString(challenge.Token)
	if err != nil || len(decodedToken) < 16 ||
		base64.RawURLEncoding.EncodeToString(decodedToken) != challenge.Token {
		return "", "", ErrOrder
	}
	thumbprint, err := jose.Thumbprint(accountKey)
	if err != nil {
		return "", "", ErrOrder
	}
	keyAuthorization := challenge.Token + "." + thumbprint
	switch challenge.Type {
	case acme.HTTP01:
		return challenge.Token, keyAuthorization, nil
	case acme.DNS01:
		digest := sha256.Sum256([]byte(keyAuthorization))
		return "", base64.RawURLEncoding.EncodeToString(digest[:]), nil
	default:
		return "", "", ErrOrder
	}
}

// VerifyGenericCertificate checks the issued chain against the configured CA
// roots and the exact CSR/order identity. It does not install a certificate.
func VerifyGenericCertificate(leaf *x509.Certificate,
	intermediates []*x509.Certificate, csr *x509.CertificateRequest,
	identifiers []acme.Identifier, roots *x509.CertPool,
) error {
	return VerifyGenericCertificateAt(leaf, intermediates, csr,
		identifiers, roots, time.Now())
}

// VerifyGenericCertificateAt uses an explicit verification instant when
// reconciling an order whose verified predecessor expired meanwhile.
func VerifyGenericCertificateAt(leaf *x509.Certificate,
	intermediates []*x509.Certificate, csr *x509.CertificateRequest,
	identifiers []acme.Identifier, roots *x509.CertPool,
	verificationTime time.Time,
) error {
	if leaf == nil || csr == nil || leaf.IsCA ||
		verificationTime.IsZero() ||
		acme.ValidateIssuedOrderIdentifiers(&acme.Order{
			Identifiers: identifiers,
		}, leaf, csr) != nil ||
		!bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) ||
		len(leaf.DNSNames) != len(identifiers) ||
		len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 ||
		len(leaf.URIs) != 0 {
		return ErrGenericCertificate
	}
	want := make(map[string]bool, len(identifiers))
	for _, identifier := range identifiers {
		name, valid := dnsidentity.CanonicalResponseName(identifier.Value)
		if identifier.Type != acme.DNS || !valid || want[name] {
			return ErrGenericCertificate
		}
		want[name] = true
	}
	for _, name := range leaf.DNSNames {
		canonical, valid := dnsidentity.CanonicalResponseName(name)
		if !valid || !want[canonical] {
			return ErrGenericCertificate
		}
		delete(want, canonical)
	}
	if len(want) != 0 {
		return ErrGenericCertificate
	}
	if roots == nil {
		var err error
		roots, err = x509.SystemCertPool()
		if err != nil || roots == nil {
			return ErrGenericCertificate
		}
	}
	pool := x509.NewCertPool()
	for _, intermediate := range intermediates {
		if intermediate == nil {
			return ErrGenericCertificate
		}
		pool.AddCert(intermediate)
	}
	for _, identifier := range identifiers {
		name := identifier.Value
		if strings.HasPrefix(name, "*.") {
			name = "check." + strings.TrimPrefix(name, "*.")
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: pool, DNSName: name,
			CurrentTime: verificationTime,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return ErrGenericCertificate
		}
	}
	return nil
}
