//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package genericstate

import (
	"errors"
	"os"
	"syscall"

	"github.com/BorealCryptosystems/boreal-acme/internal/statekind"
)

const secondaryKeyName = "generic-account-key-secondary.pem"

func supportsAccountRotation(kind statekind.Kind) bool {
	return kind == statekind.GenericACME || kind == statekind.MTCClient
}

func keyName(slot string) string {
	if slot == "secondary" {
		return secondaryKeyName
	}
	return "generic-account-key.pem"
}

func activeSlot(record Record) string {
	if record.FormatVersion == 1 {
		return "primary"
	}
	return record.ActiveKeySlot
}

func inactiveSlot(record Record) string {
	if activeSlot(record) == "primary" {
		return "secondary"
	}
	return "primary"
}

// ReadSelectedKey follows the durable slot pointer. It rejects a key that
// does not match the record, including after an interrupted promotion.
func (s *Store) ReadSelectedKey(record Record) ([]byte, error) {
	if s == nil || !validRecord(record) {
		return nil, ErrState
	}
	key, err := s.read(keyName(activeSlot(record)), maxKeyBytes)
	if err != nil {
		return nil, err
	}
	if DigestKey(key) != record.KeyDigest {
		clear(key)
		return nil, ErrState
	}
	return key, nil
}

// ReadCandidateKey returns the other protected slot only in a rotation phase.
func (s *Store) ReadCandidateKey(record Record) ([]byte, error) {
	if s == nil || !supportsAccountRotation(s.kind) || !validRecord(record) ||
		record.FormatVersion != 2 ||
		(record.Phase != RotationUncertain && record.Phase != RotationRetryable &&
			record.Phase != RotationRejected) {
		return nil, ErrState
	}
	key, err := s.read(keyName(inactiveSlot(record)), maxKeyBytes)
	if err != nil {
		return nil, err
	}
	if DigestKey(key) != record.CandidateDigest {
		clear(key)
		return nil, ErrState
	}
	return key, nil
}

// CreateCandidateKey durably creates the inactive slot before any JWS. An
// existing slot is never overwritten, including after an uncertain crash.
func (s *Store) CreateCandidateKey(record Record, key []byte) error {
	if s == nil || !supportsAccountRotation(s.kind) || !validRecord(record) ||
		record.Phase != Active || len(key) == 0 || len(key) > maxKeyBytes ||
		DigestKey(key) == record.KeyDigest {
		return ErrState
	}
	return s.writeExclusive(keyName(inactiveSlot(record)), key)
}

// ClearUnreferencedCandidate removes an inactive slot only while the durable
// record is active and therefore no rollover request could have been sent for
// that slot. It is used after a failed pre-request state write.
func (s *Store) ClearUnreferencedCandidate(record Record) error {
	if s == nil || s.root == nil || !supportsAccountRotation(s.kind) ||
		!validRecord(record) || record.Phase != Active {
		return ErrState
	}
	name := keyName(inactiveSlot(record))
	key, err := s.read(name, maxKeyBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	clear(key)
	if err := syscall.Unlinkat(int(s.root.Fd()), name); err != nil {
		return err
	}
	return s.root.Sync()
}

// RemoveInactiveKey unlinks only a secure inactive file after the record has
// been durably promoted. A missing file means cleanup already completed.
func (s *Store) RemoveInactiveKey(record Record) error {
	if s == nil || s.root == nil || !supportsAccountRotation(s.kind) ||
		!validRecord(record) || record.Phase != RotationCleanup {
		return ErrState
	}
	name := keyName(inactiveSlot(record))
	key, err := s.read(name, maxKeyBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer clear(key)
	if DigestKey(key) != record.CandidateDigest {
		return ErrState
	}
	if err := syscall.Unlinkat(int(s.root.Fd()), name); err != nil {
		return err
	}
	return s.root.Sync()
}
