// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package transport verifies public MTC policies and CA and mirror distribution data.
// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package transport

import (
	"errors"
)

var errInput = errors.New("mtc rpc: invalid request")
