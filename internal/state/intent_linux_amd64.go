// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
)

// StandaloneIntent is durable before sending the verified key and primary
// representation to the server. The operation ID is reused after an uncertain
// IPC outcome, allowing the server to return its committed generation.
type StandaloneIntent struct {
	OperationID     string   `json:"operationID"`
	OrderURL        string   `json:"orderURL"`
	CertificateURL  string   `json:"certificateURL"`
	AlternateURLs   []string `json:"alternateURLs,omitempty"`
	SubjectArtifact string   `json:"subjectArtifact"`
	PrimaryArtifact string   `json:"primaryArtifact"`
	PolicyDigest    string   `json:"policyDigest"`
	Serial          string   `json:"serial"`
	TBSDigest       string   `json:"tbsDigest"`
}

// RelativeIntent upgrades only the generation identified by
// ExpectedGeneration, for the same serial, TBS and subject key.
type RelativeIntent struct {
	OperationID        string `json:"operationID"`
	RelativeArtifact   string `json:"relativeArtifact"`
	ExpectedGeneration string `json:"expectedGeneration"`
	Serial             string `json:"serial"`
	TBSDigest          string `json:"tbsDigest"`
	LandmarkID         string `json:"landmarkID"`
}

// InstallIntent has exactly one variant. No partial mixture is admitted.
type InstallIntent struct {
	FormatVersion int               `json:"formatVersion"`
	Standalone    *StandaloneIntent `json:"standalone,omitempty"`
	Relative      *RelativeIntent   `json:"relative,omitempty"`
}

func (intent InstallIntent) operationID() string {
	if intent.Standalone != nil {
		return intent.Standalone.OperationID
	}
	if intent.Relative != nil {
		return intent.Relative.OperationID
	}
	return ""
}

func (s *Store) SaveIntent(intent InstallIntent) error {
	if !validIntent(intent) {
		return ErrState
	}
	encoded, err := json.Marshal(intent)
	if err != nil || len(encoded) > maxReceipt {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkIntentPrerequisite(intent); err != nil {
		return err
	}
	prior, err := s.readUnlocked("intent.json", maxReceipt)
	if err == nil {
		if bytes.Equal(prior, encoded) {
			return nil
		}
		return ErrRollback
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.writeAtomic("intent.json", encoded)
}

func (s *Store) LoadIntent() (InstallIntent, bool, error) {
	data, err := s.read("intent.json", maxReceipt)
	if errors.Is(err, os.ErrNotExist) {
		return InstallIntent{}, false, nil
	}
	if err != nil {
		return InstallIntent{}, false, err
	}
	var intent InstallIntent
	if decodeStateRecord(data, &intent) != nil || !validIntent(intent) {
		return InstallIntent{}, false, ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkIntentPrerequisite(intent); err != nil {
		return InstallIntent{}, false, err
	}
	return intent, true, nil
}

func (s *Store) ClearIntent(operationID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.readUnlocked("intent.json", maxReceipt)
	if errors.Is(err, os.ErrNotExist) {
		return ErrState
	}
	var intent InstallIntent
	if err != nil || decodeStateRecord(data, &intent) != nil ||
		!validIntent(intent) || intent.operationID() != operationID {
		return ErrState
	}
	if err := os.Remove(s.path("intent.json")); err != nil {
		return err
	}
	return s.root.Sync()
}

func (s *Store) checkIntentPrerequisite(intent InstallIntent) error {
	var names []string
	if primary := intent.Standalone; primary != nil {
		pending, err := s.readUnlocked("pending.json", maxReceipt)
		var order PendingOrder
		if err != nil || decodeStateRecord(pending, &order) != nil ||
			!validPending(order) || order.OrderURL != primary.OrderURL ||
			order.SubjectArtifact != primary.SubjectArtifact {
			return ErrState
		}
		names = []string{primary.SubjectArtifact, primary.PrimaryArtifact}
	} else {
		relative := intent.Relative
		active, err := s.readUnlocked("active.json", maxReceipt)
		var record Receipt
		if err != nil || decodeStateRecord(active, &record) != nil ||
			!validReceipt(record) ||
			record.Serial != relative.Serial ||
			record.TBSDigest != relative.TBSDigest {
			return ErrState
		}
		if record.Stage == Standalone {
			if record.ServerGeneration != relative.ExpectedGeneration {
				return ErrState
			}
		} else if record.Stage != Relative ||
			record.RelativeArtifact != relative.RelativeArtifact ||
			record.LandmarkID != relative.LandmarkID {
			return ErrState
		}
		names = []string{relative.RelativeArtifact}
	}
	for _, name := range names {
		data, err := s.verifiedArtifact(name)
		if err != nil {
			return err
		}
		clear(data)
	}
	return nil
}

func validIntent(intent InstallIntent) bool {
	if intent.FormatVersion != FormatVersion || (intent.Standalone == nil) ==
		(intent.Relative == nil) {
		return false
	}
	if primary := intent.Standalone; primary != nil {
		return validOperationID(primary.OperationID) &&
			primary.OrderURL != "" && primary.CertificateURL != "" &&
			strings.HasPrefix(primary.SubjectArtifact, "subject-") &&
			strings.HasPrefix(primary.PrimaryArtifact, "standalone-") &&
			artifactName.MatchString(primary.SubjectArtifact) &&
			artifactName.MatchString(primary.PrimaryArtifact) &&
			validDigest(primary.PolicyDigest) && validDigest(primary.TBSDigest) &&
			primary.Serial != "" && validAlternateURLs(primary.AlternateURLs)
	}
	relative := intent.Relative
	return validOperationID(relative.OperationID) &&
		strings.HasPrefix(relative.RelativeArtifact, "relative-") &&
		artifactName.MatchString(relative.RelativeArtifact) &&
		validDigest(relative.ExpectedGeneration) &&
		validDigest(relative.TBSDigest) && relative.Serial != "" &&
		relative.LandmarkID != ""
}

func validOperationID(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 16 &&
		base64.RawURLEncoding.EncodeToString(decoded) == value
}
