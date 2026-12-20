// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
)

const MaxFinalizeAttempts = 3

// FinalizeIntent survives a lost finalize response. A ready order with this
// marker needs explicit operator confirmation before another POST.
type FinalizeIntent struct {
	FormatVersion int    `json:"formatVersion"`
	AccountURL    string `json:"accountURL"`
	OrderURL      string `json:"orderURL"`
	FinalizeURL   string `json:"finalizeURL"`
	CSRArtifact   string `json:"csrArtifact"`
	Attempts      uint8  `json:"attempts,omitempty"`
	CreatedAt     string `json:"createdAt"`
}

func validFinalize(intent FinalizeIntent) bool {
	return intent.FormatVersion == FormatVersion && intent.AccountURL != "" &&
		intent.OrderURL != "" && intent.FinalizeURL != "" &&
		strings.HasPrefix(intent.CSRArtifact, "csr-") &&
		artifactName.MatchString(intent.CSRArtifact) &&
		intent.Attempts <= MaxFinalizeAttempts &&
		validTime(intent.CreatedAt)
}

func (s *Store) SaveFinalize(intent FinalizeIntent) error {
	if s == nil || !validFinalize(intent) {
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
		!validPending(pending) || pending.AccountURL != intent.AccountURL ||
		pending.OrderURL != intent.OrderURL ||
		pending.CSRArtifact != intent.CSRArtifact {
		return ErrState
	}
	csr, err := s.verifiedArtifact(intent.CSRArtifact)
	if err != nil {
		return err
	}
	clear(csr)
	_, err = s.readUnlocked("finalize.json", maxReceipt)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return ErrRollback
	}
	return s.writeAtomic("finalize.json", encoded)
}

// ReserveFinalizeRetry consumes one attempt before another JWS can be sent.
// A marker with no counter has no remaining retry budget.
func (s *Store) ReserveFinalizeRetry(expected FinalizeIntent) error {
	if s == nil || !validFinalize(expected) || expected.Attempts == 0 ||
		expected.Attempts >= MaxFinalizeAttempts {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.readUnlocked("finalize.json", maxReceipt)
	if err != nil {
		return err
	}
	var current FinalizeIntent
	if decodeStateRecord(data, &current) != nil || current != expected {
		return ErrState
	}
	current.Attempts++
	encoded, err := json.Marshal(current)
	if err != nil || len(encoded) > maxReceipt {
		return ErrState
	}
	return s.writeAtomic("finalize.json", encoded)
}

func (s *Store) LoadFinalize() (FinalizeIntent, bool, error) {
	if s == nil {
		return FinalizeIntent{}, false, ErrState
	}
	data, err := s.read("finalize.json", maxReceipt)
	if errors.Is(err, os.ErrNotExist) {
		return FinalizeIntent{}, false, nil
	}
	if err != nil {
		return FinalizeIntent{}, false, err
	}
	var intent FinalizeIntent
	if decodeStateRecord(data, &intent) != nil || !validFinalize(intent) {
		return FinalizeIntent{}, false, ErrState
	}
	csr, err := s.ReadArtifact(intent.CSRArtifact)
	if err != nil {
		return FinalizeIntent{}, false, err
	}
	clear(csr)
	return intent, true, nil
}

func (s *Store) ClearFinalizeForValidOrder(orderURL, csrArtifact string) error {
	if s == nil {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.readUnlocked("finalize.json", maxReceipt)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var intent FinalizeIntent
	if err != nil || decodeStateRecord(data, &intent) != nil ||
		!validFinalize(intent) || intent.OrderURL != orderURL ||
		intent.CSRArtifact != csrArtifact {
		return ErrState
	}
	if err := os.Remove(s.path("finalize.json")); err != nil {
		return err
	}
	return s.root.Sync()
}
