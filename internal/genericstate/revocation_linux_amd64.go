//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package genericstate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"

	"github.com/BorealCryptosystems/boreal-acme/internal/statekind"
)

const maxRevocationRecordBytes = 4096

type RevocationPhase string

const (
	RevocationUncertain RevocationPhase = "uncertain"
	RevocationConfirmed RevocationPhase = "confirmed"
)

type RevocationSigner string

const (
	RevocationAccountKey     RevocationSigner = "account"
	RevocationCertificateKey RevocationSigner = "certificate"
)

// RevocationIntent binds one signed request to a certificate and signer. It
// stores only digests, not the private key or the certificate bytes.
type RevocationIntent struct {
	FormatVersion     int              `json:"formatVersion"`
	DirectoryURL      string           `json:"directoryURL"`
	EndpointURL       string           `json:"endpointURL"`
	CertificateDigest string           `json:"certificateDigest"`
	Signer            RevocationSigner `json:"signer"`
	SignerDigest      string           `json:"signerDigest"`
	AccountURL        string           `json:"accountURL,omitempty"`
	Reason            *int             `json:"reason,omitempty"`
	Phase             RevocationPhase  `json:"phase"`
}

func (s *Store) ReadRevocationIntent() (RevocationIntent, error) {
	if s == nil || !supportsRevocationIntent(s.kind) {
		return RevocationIntent{}, ErrState
	}
	data, err := s.read("generic-revocation.json", maxRevocationRecordBytes)
	if err != nil {
		return RevocationIntent{}, err
	}
	defer clear(data)
	if checkRevocationFields(data) != nil {
		return RevocationIntent{}, ErrState
	}
	var intent RevocationIntent
	if json.Unmarshal(data, &intent) != nil || !validRevocationIntent(intent) {
		return RevocationIntent{}, ErrState
	}
	return intent, nil
}

func (s *Store) SaveRevocationIntent(intent RevocationIntent) error {
	if s == nil || !supportsRevocationIntent(s.kind) || !validRevocationIntent(intent) {
		return ErrState
	}
	data, err := json.Marshal(intent)
	if err != nil || len(data) > maxRevocationRecordBytes {
		return ErrState
	}
	return s.writeAtomic("generic-revocation.json", data)
}

func supportsRevocationIntent(kind statekind.Kind) bool {
	return kind == statekind.GenericACME || kind == statekind.MTCAccount ||
		kind == statekind.MTCClient
}

func validRevocationIntent(intent RevocationIntent) bool {
	if intent.FormatVersion != 1 || !validExactStateURL(intent.DirectoryURL, false) ||
		!validExactStateURL(intent.EndpointURL, true) ||
		!validKeyDigest(intent.CertificateDigest) || !validKeyDigest(intent.SignerDigest) ||
		(intent.Phase != RevocationUncertain && intent.Phase != RevocationConfirmed) ||
		intent.Reason != nil && (*intent.Reason < 0 || *intent.Reason > 10 || *intent.Reason == 7) {
		return false
	}
	if intent.Signer == RevocationAccountKey {
		return validAccountURL(intent.AccountURL)
	}
	return intent.Signer == RevocationCertificateKey && intent.AccountURL == ""
}

func checkRevocationFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return ErrState
	}
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return ErrState
		}
		seen[name] = true
		switch name {
		case "formatVersion", "directoryURL", "endpointURL", "certificateDigest", "signer",
			"signerDigest", "accountURL", "reason", "phase":
		default:
			return ErrState
		}
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil {
			return ErrState
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF {
		return ErrState
	}
	return nil
}

func DigestPublicData(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}
