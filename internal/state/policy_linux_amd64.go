// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import "encoding/json"

// RebindPolicy changes only the digest of the exact receipt reverified by
// the caller. SaveActive retains its stricter issuance and stage rules.
func (s *Store) RebindPolicy(expected Receipt, digest string) error {
	if s == nil || !validDigest(digest) {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.sameActive(expected) {
		return ErrState
	}
	if expected.PolicyDigest == digest {
		return nil
	}
	expected.PolicyDigest = digest
	data, err := json.Marshal(expected)
	if err != nil || len(data) > maxReceipt {
		return ErrState
	}
	return s.writeAtomic("active.json", data)
}
