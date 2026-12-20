// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"encoding/json"
	"errors"
	"os"
	"time"
)

// RelativeWait prevents a watcher restart from polling before a CA's
// Retry-After. It is bound to the active standalone generation.
type RelativeWait struct {
	FormatVersion    int    `json:"formatVersion"`
	OrderURL         string `json:"orderURL"`
	ServerGeneration string `json:"serverGeneration"`
	NotBefore        string `json:"notBefore"`
	RequiresOperator bool   `json:"requiresOperator,omitempty"`
}

func (s *Store) ReadRelativeWait() (RelativeWait, bool, error) {
	if s == nil {
		return RelativeWait{}, false, ErrState
	}
	data, err := s.read("relative-wait.json", maxReceipt)
	if errors.Is(err, os.ErrNotExist) {
		return RelativeWait{}, false, nil
	}
	if err != nil {
		return RelativeWait{}, false, err
	}
	var wait RelativeWait
	if decodeStateRecord(data, &wait) != nil || !validRelativeWait(wait) {
		return RelativeWait{}, false, ErrState
	}
	return wait, true, nil
}

func validRelativeWait(wait RelativeWait) bool {
	return wait.FormatVersion == FormatVersion && wait.OrderURL != "" &&
		validDigest(wait.ServerGeneration) && validTime(wait.NotBefore)
}

func (s *Store) SaveRelativeWait(wait RelativeWait) error {
	if s == nil || !validRelativeWait(wait) {
		return ErrState
	}
	encoded, err := json.Marshal(wait)
	if err != nil || len(encoded) > maxReceipt {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	activeData, err := s.readUnlocked("active.json", maxReceipt)
	var active Receipt
	if err != nil || decodeStateRecord(activeData, &active) != nil ||
		!validReceipt(active) || active.Stage != Standalone ||
		active.OrderURL != wait.OrderURL ||
		active.ServerGeneration != wait.ServerGeneration {
		return ErrState
	}
	priorData, err := s.readUnlocked("relative-wait.json", maxReceipt)
	if err == nil {
		var prior RelativeWait
		if decodeStateRecord(priorData, &prior) != nil || !validRelativeWait(prior) {
			return ErrState
		}
		if prior.OrderURL == wait.OrderURL &&
			prior.ServerGeneration == wait.ServerGeneration {
			oldTime, _ := time.Parse(time.RFC3339, prior.NotBefore)
			newTime, _ := time.Parse(time.RFC3339, wait.NotBefore)
			if oldTime.After(newTime) {
				return ErrRollback
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.writeAtomic("relative-wait.json", encoded)
}

func (s *Store) LoadRelativeWait(active Receipt) (time.Duration, bool, error) {
	if s == nil || !validReceipt(active) || active.Stage != Standalone {
		return 0, false, ErrState
	}
	wait, exists, err := s.ReadRelativeWait()
	if err != nil {
		return 0, false, err
	}
	if !exists {
		return 0, false, nil
	}
	if wait.OrderURL != active.OrderURL ||
		wait.ServerGeneration != active.ServerGeneration {
		return 0, false, nil
	}
	notBefore, _ := time.Parse(time.RFC3339, wait.NotBefore)
	remaining := time.Until(notBefore)
	if remaining <= 0 {
		return 0, false, nil
	}
	return remaining, true, nil
}
