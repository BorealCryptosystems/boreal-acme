// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package ledger parses the canonical active landmark listing.
// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package ledger

import (
	"errors"
)

var ErrLimit = errors.New("mtc ledger: log capacity reached")

var ErrCorrupt = errors.New("mtc ledger: inconsistent state")
