// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package subject creates and reloads the subscriber's ML-DSA-87 TLS key and
// its single-name PKCS#10 request. The ACME account has a separate key.
package subject

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math"
	"strings"
)

var ErrSubject = errors.New("invalid MTC subscriber identity")

const MaxKeyBytes = 64 << 10

// Generate returns a private PKCS#8 PEM and a signed CSR. Callers must store
// the key owner-only before making a network request and clear the PEM buffer
// after use. Go does not guarantee erasure of copies kept by the runtime.
func Generate(domain string) ([]byte, *x509.CertificateRequest, error) {
	if !validDomain(domain) {
		return nil, nil, ErrSubject
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	defer clear(der)
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if len(encoded) > MaxKeyBytes {
		clear(encoded)
		return nil, nil, ErrSubject
	}
	csr, err := Request(key, domain)
	if err != nil {
		clear(encoded)
		return nil, nil, err
	}
	return encoded, csr, nil
}

// Parse accepts only an unencrypted, exact ML-DSA-87 PKCS#8 PEM block.
func Parse(encoded []byte) (crypto.Signer, error) {
	if len(encoded) == 0 || len(encoded) > MaxKeyBytes ||
		!bytes.HasPrefix(encoded, []byte("-----BEGIN PRIVATE KEY-----")) {
		return nil, ErrSubject
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "PRIVATE KEY" ||
		len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrSubject
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, ErrSubject
	}
	key, ok := parsed.(*mldsa.PrivateKey)
	if !ok || key == nil || key.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, ErrSubject
	}
	return key, nil
}

// Request signs a CSR for exactly one DNS name; no wildcard or other SAN is
// inserted. The server and CA still validate the requested identity.
func Request(signer crypto.Signer, domain string) (*x509.CertificateRequest, error) {
	if !validDomain(domain) || signer == nil {
		return nil, ErrSubject
	}
	key, ok := signer.(*mldsa.PrivateKey)
	if !ok || key.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, ErrSubject
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{DNSNames: []string{domain}}, key)
	if err != nil || len(der) > math.MaxUint16 {
		return nil, ErrSubject
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil ||
		len(csr.DNSNames) != 1 || csr.DNSNames[0] != domain {
		return nil, ErrSubject
	}
	return csr, nil
}

func validDomain(domain string) bool {
	if len(domain) < 4 || len(domain) > 253 ||
		strings.ContainsAny(domain, "*/:@ \t\r\n") ||
		strings.ToLower(domain) != domain ||
		!strings.Contains(domain, ".") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 ||
			label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if character < 'a' || character > 'z' {
				if character < '0' || character > '9' {
					if character != '-' {
						return false
					}
				}
			}
		}
	}
	return true
}

// ValidDomain checks the exact DNS form accepted by Generate and Request.
func ValidDomain(domain string) bool { return validDomain(domain) }
