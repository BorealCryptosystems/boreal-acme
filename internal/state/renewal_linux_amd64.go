// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"time"
)

// RenewalSchedule is local advice, never evidence of certificate validity.
// A relative attachment leaves the underlying issuance and schedule intact.
type RenewalSchedule struct {
	FormatVersion   int       `json:"formatVersion"`
	PrimaryArtifact string    `json:"primaryArtifact"`
	PolicyDigest    string    `json:"policyDigest"`
	Source          string    `json:"source"`
	CheckedAt       time.Time `json:"checkedAt"`
	NextCheck       time.Time `json:"nextCheck"`
	RenewAt         time.Time `json:"renewAt"`
	NotAfter        time.Time `json:"notAfter"`
}

func (r RenewalSchedule) valid() bool {
	return r.FormatVersion == FormatVersion && artifactName.MatchString(r.PrimaryArtifact) &&
		validDigest(r.PolicyDigest) && (r.Source == "ari" || r.Source == "local") &&
		!r.CheckedAt.IsZero() && r.CheckedAt.Before(r.NotAfter) &&
		!r.RenewAt.IsZero() && r.RenewAt.Before(r.NotAfter) &&
		r.NextCheck.Sub(r.CheckedAt) >= time.Minute && r.NextCheck.Sub(r.CheckedAt) <= 24*time.Hour
}

func (s *Store) LoadRenewalSchedule(active Receipt) (RenewalSchedule, bool, error) {
	data, err := s.read("renewal-schedule.json", maxReceipt)
	if errors.Is(err, os.ErrNotExist) {
		return RenewalSchedule{}, false, nil
	}
	if err != nil {
		return RenewalSchedule{}, false, err
	}
	var r RenewalSchedule
	if decodeStateRecord(data, &r) != nil || !r.valid() {
		return RenewalSchedule{}, false, ErrState
	}
	if r.PrimaryArtifact != active.PrimaryArtifact || r.PolicyDigest != active.PolicyDigest {
		return RenewalSchedule{}, false, nil
	}
	return r, true, nil
}

func (s *Store) SaveRenewalSchedule(active Receipt, r RenewalSchedule) error {
	if s == nil || !r.valid() || r.PrimaryArtifact != active.PrimaryArtifact || r.PolicyDigest != active.PolicyDigest {
		return ErrState
	}
	data, err := json.Marshal(r)
	if err != nil || len(data) > maxReceipt {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.sameActive(active) {
		return ErrState
	}
	return s.writeAtomic("renewal-schedule.json", data)
}

func (s *Store) sameActive(expected Receipt) bool {
	saved, err := s.readUnlocked("active.json", maxReceipt)
	if err != nil || !validReceipt(expected) {
		return false
	}
	data, err := json.Marshal(expected)
	return err == nil && bytes.Equal(data, saved)
}
