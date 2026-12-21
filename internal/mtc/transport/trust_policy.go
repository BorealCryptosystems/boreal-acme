// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package transport

import (
	"crypto/x509"
)

type PolicySerialRange struct {
	Start string
	End   string
}

func rootPool(rootsDER [][]byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, der := range rootsDER {
		cert, err := x509.ParseCertificate(der)
		if err != nil || !cert.IsCA {
			return nil, errInput
		}
		pool.AddCert(cert)
	}
	return pool, nil
}

// The format has a fixed nesting structure. Reject deeper input before the
// general JSON decoder allocates nested values or performs duplicate work.
func boundedJSONDepth(data []byte, limit int) bool {
	depth := 0
	inString := false
	escaped := false
	for _, octet := range data {
		if inString {
			if escaped {
				escaped = false
			} else if octet == '\\' {
				escaped = true
			} else if octet == '"' {
				inString = false
			}
			continue
		}
		switch octet {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > limit {
				return false
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && !inString && !escaped
}
