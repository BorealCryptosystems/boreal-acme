// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package checkpoint defines the authenticated tree state shared by the MTC
// issuance log, continuity guard, and cosigners.
// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package checkpoint

import (
	"errors"

	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/merkle"
)

var ErrInvalid = errors.New("mtc checkpoint: invalid tree state")

// State is a complete tree root. Origin is the C2SP log origin, not a URL.
// A nonempty state must be compared with a trusted predecessor before use.
type State struct {
	Origin string
	Size   uint64
	Root   merkle.Hash
}

func (s State) Validate() error {
	if len(s.Origin) == 0 || len(s.Origin) > 255 ||
		s.Size > merkle.MaxTreeSize ||
		(s.Size == 0 && s.Root != merkle.EmptyHash()) {
		return ErrInvalid
	}
	for _, r := range s.Origin {
		if r < 0x21 || r > 0x7e {
			return ErrInvalid
		}
	}
	return nil
}
