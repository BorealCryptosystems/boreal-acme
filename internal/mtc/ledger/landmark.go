// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package ledger

import (
	"time"
)

// Landmark is an immutable entry of the MTC landmark sequence. Number zero
// always describes an empty tree and has an expiration of zero.
type Landmark struct {
	Number      uint64
	Size        uint64
	Expires     int64
	AllocatedAt int64
}

// ActiveAt reports whether the landmark has not reached its expiration instant.
func (landmark Landmark) ActiveAt(now time.Time) bool {
	return !now.IsZero() && time.Unix(landmark.Expires, 0).After(now)
}
