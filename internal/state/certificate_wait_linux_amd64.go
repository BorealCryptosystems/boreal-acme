// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"encoding/json"
	"errors"
	"os"
	"time"
)

// CertificateWait binds a server's 202 Retry-After to one known order and its
// certificate URL. It survives a CLI restart without permitting an early GET.
type CertificateWait struct {
	FormatVersion    int    `json:"formatVersion"`
	OrderURL         string `json:"orderURL"`
	CertificateURL   string `json:"certificateURL"`
	NotBefore        string `json:"notBefore"`
	RequiresOperator bool   `json:"requiresOperator,omitempty"`
}

func (s *Store) ReadCertificateWait() (CertificateWait, bool, error) {
	if s == nil {
		return CertificateWait{}, false, ErrState
	}
	data, err := s.read("certificate-wait.json", maxReceipt)
	if errors.Is(err, os.ErrNotExist) {
		return CertificateWait{}, false, nil
	}
	if err != nil {
		return CertificateWait{}, false, err
	}
	var wait CertificateWait
	if decodeStateRecord(data, &wait) != nil || !validCertificateWaitSyntax(wait) {
		return CertificateWait{}, false, ErrState
	}
	return wait, true, nil
}

func validCertificateWaitSyntax(wait CertificateWait) bool {
	return wait.FormatVersion == FormatVersion &&
		validStateResourceSyntax(wait.OrderURL) &&
		validStateResourceSyntax(wait.CertificateURL) &&
		validTime(wait.NotBefore)
}

func validCertificateWait(wait CertificateWait, directory string,
	allowedOrigins []string,
) bool {
	return validCertificateWaitSyntax(wait) &&
		validKnownOrderURL(directory, wait.OrderURL, allowedOrigins...) &&
		validKnownOrderURL(directory, wait.CertificateURL, allowedOrigins...)
}

func (s *Store) SaveCertificateWait(wait CertificateWait) error {
	if s == nil {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var directory string
	var allowedOrigins []string
	pendingData, err := s.readUnlocked("pending.json", maxReceipt)
	if err == nil {
		var pending PendingOrder
		if decodeStateRecord(pendingData, &pending) != nil || !validPending(pending) ||
			pending.OrderURL != wait.OrderURL {
			return ErrState
		}
		directory = pending.DirectoryURL
		allowedOrigins = pending.AllowedOrigins
	} else if errors.Is(err, os.ErrNotExist) {
		activeData, readErr := s.readUnlocked("active.json", maxReceipt)
		var active Receipt
		if readErr != nil || decodeStateRecord(activeData, &active) != nil ||
			!validReceipt(active) || active.OrderURL != wait.OrderURL ||
			active.CertificateURL != wait.CertificateURL {
			return ErrState
		}
		directory = active.DirectoryURL
		allowedOrigins = active.AllowedOrigins
	} else {
		return err
	}
	if !validCertificateWait(wait, directory, allowedOrigins) {
		return ErrState
	}
	priorData, err := s.readUnlocked("certificate-wait.json", maxReceipt)
	if err == nil {
		var prior CertificateWait
		if decodeStateRecord(priorData, &prior) != nil ||
			!validCertificateWaitSyntax(prior) {
			return ErrState
		}
		if prior.OrderURL == wait.OrderURL && prior.CertificateURL == wait.CertificateURL {
			oldTime, parseErr := time.Parse(time.RFC3339, prior.NotBefore)
			newTime, nextErr := time.Parse(time.RFC3339, wait.NotBefore)
			if parseErr != nil || nextErr != nil || oldTime.After(newTime) {
				return ErrRollback
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	encoded, err := json.Marshal(wait)
	if err != nil || len(encoded) > maxReceipt {
		return ErrState
	}
	return s.writeAtomic("certificate-wait.json", encoded)
}

func (s *Store) LoadCertificateWait(orderURL, certificateURL string) (time.Duration, bool, error) {
	wait, exists, err := s.ReadCertificateWait()
	if err != nil {
		return 0, false, err
	}
	if !exists || wait.OrderURL != orderURL {
		return 0, false, nil
	}
	notBefore, _ := time.Parse(time.RFC3339, wait.NotBefore)
	remaining := time.Until(notBefore)
	if remaining <= 0 {
		return 0, false, nil
	}
	if wait.CertificateURL != certificateURL {
		return 0, false, ErrState
	}
	return remaining, true, nil
}
