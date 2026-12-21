// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package jose

// SLHProofV1Claims is the signed, route-bound Bigfoot CA proof payload.
// Times are Unix seconds; RequestSHA256 is base64url SHA-256 of the exact
// serialized request field bytes in the received JSON envelope. Parameters
// contains semantic route variables, not a proxy-controlled URL path.
type SLHProofV1Claims struct {
	Version       int               `json:"version"`
	Issuer        string            `json:"iss"`
	Subject       string            `json:"sub"`
	Audience      string            `json:"aud"`
	IssuedAt      int64             `json:"iat"`
	Expiry        int64             `json:"exp"`
	ID            string            `json:"jti"`
	Operation     string            `json:"operation"`
	Method        string            `json:"method"`
	Route         string            `json:"route"`
	Parameters    map[string]string `json:"parameters"`
	RequestSHA256 string            `json:"request_sha256"`
}
