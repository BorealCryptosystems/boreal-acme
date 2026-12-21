// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package acme

import (
	"crypto"
	"encoding/base64"
	"fmt"

	"github.com/BorealCryptosystems/boreal-acme/internal/jose"
)

type ChallengeType string

const (
	// HTTP01 is the http-01 ACME challenge type
	HTTP01 ChallengeType = "http-01"
	// DNS01 is the dns-01 ACME challenge type
	DNS01 ChallengeType = "dns-01"
)

// Challenge represents an ACME response Challenge type.
type Challenge struct {
	ID          string        `json:"-"`
	Value       string        `json:"-"`
	Type        ChallengeType `json:"type"`
	Status      Status        `json:"status"`
	Token       string        `json:"token"`
	ValidatedAt string        `json:"validated,omitempty"`
	URL         string        `json:"url"`
	Target      string        `json:"target,omitempty"`
	Error       *Error        `json:"error,omitempty"`
	// PoP-01 returns the exact order SPKI and encapsulated ciphertext.
	Key                 string `json:"key,omitempty"`
	ChallengeCiphertext string `json:"challenge_ciphertext,omitempty"`
}

// KeyAuthorization creates the ACME key authorization value from a token
// and a jwk.
func KeyAuthorization(token string, jwk *jose.JSONWebKey) (string, error) {
	thumbprint, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("error generating JWK thumbprint: %w", err)
	}
	encPrint := base64.RawURLEncoding.EncodeToString(thumbprint)
	return fmt.Sprintf("%s.%s", token, encPrint), nil
}
