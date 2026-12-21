// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
)

// mtcLifecycleRequest is the versioned extension of ACME finalize. The
// certificate is the exact DER presented by the client, not a chain or an
// identifier that could silently select another MTC representation.
type mtcLifecycleRequest struct {
	Version             int
	Operation           string
	PreviousCertificate []byte
	Proof               string
}

// mtcLifecycleCanonicalRequest is the exact signed application request. Its
// serialized field order and base64url spelling are fixed by the lifecycle wire
// contract; whitespace or padding in a received extension is not trusted.
func mtcLifecycleCanonicalRequest(csrDER []byte,
	request mtcLifecycleRequest,
) ([]byte, error) {
	if len(csrDER) == 0 || len(request.PreviousCertificate) == 0 ||
		(request.Operation != "renew" && request.Operation != "rekey") {
		return nil, errors.New("incomplete MTC lifecycle request")
	}
	return json.Marshal(struct {
		CSR                 string `json:"csr"`
		PreviousCertificate string `json:"previousCertificate"`
		Operation           string `json:"operation"`
	}{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
		PreviousCertificate: base64.RawURLEncoding.EncodeToString(
			request.PreviousCertificate),
		Operation: request.Operation,
	})
}

// CanonicalMTCLifecycleRequest returns the exact application bytes bound by
// the old-key proof. Clients use this same encoding before signing a finalize
// request; the CA reconstructs it independently from the received fields.
func CanonicalMTCLifecycleRequest(csrDER, previousDER []byte,
	operation string,
) ([]byte, error) {
	return mtcLifecycleCanonicalRequest(csrDER, mtcLifecycleRequest{
		Operation: operation, PreviousCertificate: previousDER,
	})
}
