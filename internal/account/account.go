// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package account manages a separate ES256 ACME account key. The subject's
// ML-DSA-87 TLS key is never used to sign account requests.
package account

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"github.com/BorealCryptosystems/boreal-acme/internal/jose"
)

var ErrAccount = errors.New("invalid ACME account key")

// Generate returns an unencrypted PKCS#8 PEM for exclusive owner-only storage.
func Generate() ([]byte, *jose.JSONWebKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	defer clear(der)
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if len(encoded) > 64<<10 {
		clear(encoded)
		return nil, nil, ErrAccount
	}
	return encoded, &jose.JSONWebKey{Key: key,
		Algorithm: jose.ES256, Use: "sig"}, nil
}

// Parse accepts exactly one private ES256 PKCS#8 PEM block.
func Parse(encoded []byte) (*jose.JSONWebKey, error) {
	if len(encoded) == 0 || len(encoded) > 64<<10 ||
		!bytes.HasPrefix(encoded, []byte("-----BEGIN PRIVATE KEY-----")) {
		return nil, ErrAccount
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "PRIVATE KEY" ||
		len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrAccount
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, ErrAccount
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() || !key.Curve.IsOnCurve(key.X, key.Y) {
		return nil, ErrAccount
	}
	return &jose.JSONWebKey{Key: key,
		Algorithm: jose.ES256, Use: "sig"}, nil
}
