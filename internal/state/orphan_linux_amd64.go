// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"os"
	"strings"
	"syscall"
)

// PruneUnreferencedIssueArtifacts removes artifacts created before a durable
// order intent. Any in-flight record blocks cleanup, including malformed
// records: a failed cleanup is safer than deleting material needed for resume.
func (s *Store) PruneUnreferencedIssueArtifacts(names ...string) error {
	if s == nil {
		return ErrState
	}
	for _, name := range names {
		if name != "" && (!artifactName.MatchString(name) ||
			!strings.HasPrefix(name, "subject-") &&
				!strings.HasPrefix(name, "csr-")) {
			return ErrState
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root == nil {
		return ErrState
	}
	for _, record := range []string{
		"creation.json", "pending.json", "finalize.json", "intent.json",
	} {
		_, err := s.readUnlocked(record, maxReceipt)
		if err == nil {
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	var active Receipt
	data, err := s.readUnlocked("active.json", maxReceipt)
	if err == nil {
		if decodeStateRecord(data, &active) != nil || !validReceipt(active) {
			return ErrState
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	removed := false
	for _, name := range names {
		if name == "" || name == active.SubjectArtifact {
			continue
		}
		artifact, err := s.verifiedArtifact(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		clear(artifact)
		if err := syscall.Unlinkat(int(s.root.Fd()), name); err != nil {
			return err
		}
		removed = true
	}
	if removed {
		return s.root.Sync()
	}
	return nil
}
