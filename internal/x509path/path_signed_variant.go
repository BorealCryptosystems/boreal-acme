// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package x509path

import (
	"crypto"
	"crypto/x509"
)

// Only the externally verified X.509 chain enters the MTC path checks.
type pathSignedCertificate struct {
	classical  *x509.Certificate
	subjectKey crypto.PublicKey
	extensions []DERExtension
}
