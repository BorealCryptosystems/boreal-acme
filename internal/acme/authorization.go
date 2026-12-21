// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package acme

import (
	"time"
)

// Authorization represents an ACME Authorization.
type Authorization struct {
	ID         string       `json:"-"`
	Identifier Identifier   `json:"identifier"`
	Status     Status       `json:"status"`
	Challenges []*Challenge `json:"challenges"`
	Wildcard   bool         `json:"wildcard"`
	ExpiresAt  time.Time    `json:"expires"`
	Error      *Error       `json:"error,omitempty"`
}
