// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
)

// CreationIntent is durable before newOrder. Its presence blocks another
// newOrder when the first request may have reached the CA without a Location.
type CreationIntent struct {
	FormatVersion           int      `json:"formatVersion"`
	Operation               string   `json:"operation"`
	DirectoryURL            string   `json:"directoryURL"`
	AllowedOrigins          []string `json:"allowedOrigins,omitempty"`
	AccountURL              string   `json:"accountURL"`
	SubjectArtifact         string   `json:"subjectArtifact"`
	CSRArtifact             string   `json:"csrArtifact"`
	PreviousSerial          string   `json:"previousSerial,omitempty"`
	PreviousSubjectArtifact string   `json:"previousSubjectArtifact,omitempty"`
	PreviousPrimaryArtifact string   `json:"previousPrimaryArtifact,omitempty"`
	Replaces                string   `json:"replaces,omitempty"`
	CSRDigest               string   `json:"csrDigest"`
	RequestDigest           string   `json:"requestDigest"`
	KnownOrderURL           string   `json:"knownOrderURL,omitempty"`
	CreatedAt               string   `json:"createdAt"`
}

func validCreation(intent CreationIntent) bool {
	if intent.FormatVersion != FormatVersion || intent.DirectoryURL == "" ||
		intent.AccountURL == "" ||
		!strings.HasPrefix(intent.SubjectArtifact, "subject-") ||
		!artifactName.MatchString(intent.SubjectArtifact) ||
		!strings.HasPrefix(intent.CSRArtifact, "csr-") ||
		!artifactName.MatchString(intent.CSRArtifact) ||
		!strings.HasSuffix(intent.CSRArtifact, intent.CSRDigest) ||
		!validDigest(intent.CSRDigest) || !validDigest(intent.RequestDigest) ||
		!validTime(intent.CreatedAt) ||
		!validStateOrigins(intent.AllowedOrigins) ||
		intent.KnownOrderURL != "" &&
			!validKnownOrderURL(intent.DirectoryURL, intent.KnownOrderURL, intent.AllowedOrigins...) {
		return false
	}
	if intent.Replaces != "" {
		if _, _, err := acme.ParseARIIdentifier(intent.Replaces); err != nil {
			return false
		}
	}
	switch intent.Operation {
	case "issue":
		return intent.Replaces == "" && intent.PreviousSerial == "" &&
			intent.PreviousSubjectArtifact == "" &&
			intent.PreviousPrimaryArtifact == ""
	case "renew", "rekey":
		if intent.PreviousSerial == "" ||
			!strings.HasPrefix(intent.PreviousSubjectArtifact, "subject-") ||
			!artifactName.MatchString(intent.PreviousSubjectArtifact) ||
			!strings.HasPrefix(intent.PreviousPrimaryArtifact, "standalone-") ||
			!artifactName.MatchString(intent.PreviousPrimaryArtifact) {
			return false
		}
		return intent.Operation == "renew" &&
			intent.SubjectArtifact == intent.PreviousSubjectArtifact ||
			intent.Operation == "rekey" &&
				intent.SubjectArtifact != intent.PreviousSubjectArtifact
	default:
		return false
	}
}

func validKnownOrderURL(directory, value string, allowedOrigins ...string) bool {
	return value != directory &&
		acmeflow.ValidApprovedResourceURL(directory, allowedOrigins, value)
}

func validStateResourceSyntax(value string) bool {
	return acmeflow.ValidApprovedResourceURL(value, nil, value)
}

func validStateOrigins(values []string) bool {
	if len(values) > 16 {
		return false
	}
	for _, value := range values {
		if !acmeflow.ValidAdditionalOrigin(value) {
			return false
		}
	}
	return true
}

// SaveKnownCreationOrderURL records a validated Location even if the order
// body cannot be promoted to a pending order. It never clears uncertainty.
func (s *Store) SaveKnownCreationOrderURL(orderURL string) error {
	if s == nil {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.readUnlocked("creation.json", maxReceipt)
	var intent CreationIntent
	if err != nil || decodeStateRecord(data, &intent) != nil || !validCreation(intent) ||
		!validKnownOrderURL(intent.DirectoryURL, orderURL, intent.AllowedOrigins...) ||
		intent.KnownOrderURL != "" && intent.KnownOrderURL != orderURL {
		return ErrState
	}
	intent.KnownOrderURL = orderURL
	encoded, err := json.Marshal(intent)
	if err != nil || len(encoded) > maxReceipt {
		return ErrState
	}
	return s.writeAtomic("creation.json", encoded)
}

func (s *Store) SaveCreation(intent CreationIntent) error {
	if !validCreation(intent) {
		return ErrState
	}
	encoded, err := json.Marshal(intent)
	if err != nil || len(encoded) > maxReceipt {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, name := range []string{intent.SubjectArtifact, intent.CSRArtifact,
		intent.PreviousSubjectArtifact, intent.PreviousPrimaryArtifact} {
		if name == "" {
			continue
		}
		artifact, err := s.verifiedArtifact(name)
		if err != nil {
			return err
		}
		clear(artifact)
	}
	for _, name := range []string{"creation.json", "pending.json",
		challengeActivationFile} {
		_, err := s.readUnlocked(name, maxReceipt)
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			return ErrRollback
		}
	}
	return s.writeAtomic("creation.json", encoded)
}

func (s *Store) LoadCreation() (CreationIntent, bool, error) {
	data, err := s.read("creation.json", maxReceipt)
	if errors.Is(err, os.ErrNotExist) {
		return CreationIntent{}, false, nil
	}
	if err != nil {
		return CreationIntent{}, false, err
	}
	var intent CreationIntent
	if decodeStateRecord(data, &intent) != nil || !validCreation(intent) {
		return CreationIntent{}, false, ErrState
	}
	for _, name := range []string{intent.SubjectArtifact, intent.CSRArtifact,
		intent.PreviousSubjectArtifact, intent.PreviousPrimaryArtifact} {
		if name == "" {
			continue
		}
		artifact, err := s.ReadArtifact(name)
		if err != nil {
			return CreationIntent{}, false, err
		}
		clear(artifact)
	}
	return intent, true, nil
}

// ResolveCreationWithPending clears only a creation whose known order has
// already been persisted. A crash between those writes leaves both records.
func (s *Store) ResolveCreationWithPending() error {
	if s == nil {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	creationData, err := s.readUnlocked("creation.json", maxReceipt)
	if err != nil {
		return ErrState
	}
	pendingData, err := s.readUnlocked("pending.json", maxReceipt)
	if err != nil {
		return ErrState
	}
	var creation CreationIntent
	var pending PendingOrder
	if decodeStateRecord(creationData, &creation) != nil ||
		decodeStateRecord(pendingData, &pending) != nil ||
		!validCreation(creation) || !validPending(pending) ||
		pending.OrderURL == "" ||
		creation.KnownOrderURL != "" && creation.KnownOrderURL != pending.OrderURL ||
		pending.Operation != creation.Operation ||
		pending.DirectoryURL != creation.DirectoryURL ||
		!slices.Equal(pending.AllowedOrigins, creation.AllowedOrigins) ||
		pending.AccountURL != creation.AccountURL ||
		pending.SubjectArtifact != creation.SubjectArtifact ||
		pending.CSRArtifact != creation.CSRArtifact ||
		pending.PreviousSerial != creation.PreviousSerial ||
		pending.PreviousSubjectArtifact != creation.PreviousSubjectArtifact ||
		pending.PreviousPrimaryArtifact != creation.PreviousPrimaryArtifact ||
		pending.Replaces != creation.Replaces {
		return ErrState
	}
	if err := os.Remove(s.path("creation.json")); err != nil {
		return err
	}
	return s.root.Sync()
}
