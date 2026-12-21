// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package transport

import (
	"fmt"
	"strings"
)

func tileIndexPath(index uint64) string {
	parts := []string{fmt.Sprintf("%03d", index%1000)}
	for index /= 1000; index != 0; index /= 1000 {
		parts = append(parts, fmt.Sprintf("x%03d", index%1000))
	}
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, "/")
}
