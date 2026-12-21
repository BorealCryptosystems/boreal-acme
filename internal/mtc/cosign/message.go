// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package cosign implements the ML-DSA-44 subtree signature message used by
// MTC -09 and the C2SP transparency log cosignature profile.
// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package cosign

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/merkle"
)

var ErrInvalid = errors.New("mtc cosign: invalid subtree or identity")

const label = "subtree/v1\n\x00"

// Message is the exact TLS presentation-language serialization of
// CosignedSubtree in MTC -09 section 5.3.1.
func Message(name, origin string, timestamp, start, end uint64, hash merkle.Hash) ([]byte, error) {
	if !validName(name) || !validName(origin) || !merkle.ValidSubtree(start, end) ||
		start == end || (timestamp != 0 && start != 0) || timestamp > 1<<63-1 {
		return nil, ErrInvalid
	}
	data := make([]byte, 0, len(label)+2+len(name)+len(origin)+8*3+32)
	data = append(data, label...)
	data = append(data, byte(len(name)))
	data = append(data, name...)
	data = binary.BigEndian.AppendUint64(data, timestamp)
	data = append(data, byte(len(origin)))
	data = append(data, origin...)
	data = binary.BigEndian.AppendUint64(data, start)
	data = binary.BigEndian.AppendUint64(data, end)
	data = append(data, hash[:]...)
	return data, nil
}

func validName(value string) bool {
	if len(value) == 0 || len(value) > 255 {
		return false
	}
	for _, r := range value {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// KeyID is the four-byte identifier for an ML-DSA-44 C2SP note signature.
func KeyID(name string, public []byte) ([4]byte, error) {
	if !validName(name) || len(public) != 1312 {
		return [4]byte{}, ErrInvalid
	}
	h := sha256.New()
	_, _ = h.Write([]byte(name))
	_, _ = h.Write([]byte{'\n', 0x06})
	_, _ = h.Write(public)
	var id [4]byte
	copy(id[:], h.Sum(nil))
	return id, nil
}
