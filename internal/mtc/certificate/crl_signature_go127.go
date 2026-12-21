// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package certificate

import (
	"crypto/mldsa"
	"crypto/x509"
)

func checkCRLSignature(list *x509.RevocationList, public *mldsa.PublicKey) bool {
	// This in-memory certificate exposes an independently configured public
	// key to Go's CRL signature checker; it is never a path validation result.
	cosigner := &x509.Certificate{
		PublicKeyAlgorithm:    x509.MLDSA,
		PublicKey:             public,
		KeyUsage:              x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	return list.CheckSignatureFrom(cosigner) == nil
}
