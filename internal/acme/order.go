// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package acme

import (
	"time"
)

type IdentifierType string

// DNS identifies the supported RFC 8555 DNS identifier type.
const DNS IdentifierType = "dns"

// Identifier encodes the type that an order pertains to.
type Identifier struct {
	Type  IdentifierType `json:"type"`
	Value string         `json:"value"`
}

// Order contains order metadata for the ACME protocol order type.
type Order struct {
	ID                string       `json:"id"`
	Status            Status       `json:"status"`
	ExpiresAt         time.Time    `json:"expires"`
	Identifiers       []Identifier `json:"identifiers"`
	NotBefore         time.Time    `json:"notBefore"`
	NotAfter          time.Time    `json:"notAfter"`
	Error             *Error       `json:"error,omitempty"`
	AuthorizationURLs []string     `json:"authorizations"`
	FinalizeURL       string       `json:"finalize"`
	CertificateURL    string       `json:"certificate,omitempty"`
	Replaces          string       `json:"replaces,omitempty"`
	Profile           string       `json:"profile,omitempty"`
	// PopKey is the base64url DER SPKI echoed to ACME PoP-01 clients.
	PopKey string `json:"popKey,omitempty"`
}

// ValidCertificateProfile checks a non-empty profile name before it becomes
// part of a durable order intent or a signed request.
func ValidCertificateProfile(profile string) bool {
	if len(profile) == 0 || len(profile) > 64 {
		return false
	}
	for _, c := range profile {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
