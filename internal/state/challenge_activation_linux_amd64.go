//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"

	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
)

const challengeActivationFile = "challenge-activation.json"

// ChallengeActivation is durable before the first challenge POST. A matching
// pending authorization does not prove that the POST was never received, so
// the CLI must not activate that challenge again automatically.
type ChallengeActivation struct {
	FormatVersion    int    `json:"formatVersion"`
	DirectoryURL     string `json:"directoryURL"`
	AccountURL       string `json:"accountURL"`
	OrderURL         string `json:"orderURL"`
	AuthorizationURL string `json:"authorizationURL"`
	ChallengeURL     string `json:"challengeURL"`
	Token            string `json:"token"`
	CreatedAt        string `json:"createdAt"`
}

func validChallengeActivation(intent ChallengeActivation) bool {
	if intent.FormatVersion != FormatVersion ||
		!acmeflow.ValidDirectoryURL(intent.DirectoryURL) ||
		!validStateResourceSyntax(intent.AccountURL) ||
		!validStateResourceSyntax(intent.OrderURL) ||
		!validStateResourceSyntax(intent.AuthorizationURL) ||
		!validStateResourceSyntax(intent.ChallengeURL) ||
		len(intent.Token) < 22 || len(intent.Token) > 128 ||
		!validTime(intent.CreatedAt) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(intent.Token)
	return err == nil && len(decoded) >= 16 &&
		base64.RawURLEncoding.EncodeToString(decoded) == intent.Token
}

func (s *Store) SaveChallengeActivation(intent ChallengeActivation) error {
	if s == nil || !validChallengeActivation(intent) {
		return ErrState
	}
	encoded, err := json.Marshal(intent)
	if err != nil || len(encoded) > maxReceipt {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pendingData, err := s.readUnlocked("pending.json", maxReceipt)
	var pending PendingOrder
	if err != nil || decodeStateRecord(pendingData, &pending) != nil ||
		!validPending(pending) || pending.DirectoryURL != intent.DirectoryURL ||
		pending.AccountURL != intent.AccountURL || pending.OrderURL != intent.OrderURL ||
		!validKnownOrderURL(intent.DirectoryURL, intent.AuthorizationURL,
			pending.AllowedOrigins...) ||
		!validKnownOrderURL(intent.DirectoryURL, intent.ChallengeURL,
			pending.AllowedOrigins...) {
		return ErrState
	}
	if _, err := s.readUnlocked(challengeActivationFile, maxReceipt); err == nil ||
		!errors.Is(err, os.ErrNotExist) {
		return ErrRollback
	}
	return s.writeAtomic(challengeActivationFile, encoded)
}

func (s *Store) LoadChallengeActivation() (ChallengeActivation, bool, error) {
	if s == nil {
		return ChallengeActivation{}, false, ErrState
	}
	data, err := s.read(challengeActivationFile, maxReceipt)
	if errors.Is(err, os.ErrNotExist) {
		return ChallengeActivation{}, false, nil
	}
	if err != nil {
		return ChallengeActivation{}, false, err
	}
	var intent ChallengeActivation
	if decodeStateRecord(data, &intent) != nil || !validChallengeActivation(intent) {
		return ChallengeActivation{}, false, ErrState
	}
	return intent, true, nil
}

// ClearChallengeActivation requires the exact intent and a terminal remote
// authorization result already observed by the caller.
func (s *Store) ClearChallengeActivation(expected ChallengeActivation) error {
	if s == nil || !validChallengeActivation(expected) {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.readUnlocked(challengeActivationFile, maxReceipt)
	var current ChallengeActivation
	if err != nil || decodeStateRecord(data, &current) != nil ||
		!validChallengeActivation(current) || current != expected {
		return ErrState
	}
	if err := os.Remove(s.path(challengeActivationFile)); err != nil {
		return err
	}
	return s.root.Sync()
}
