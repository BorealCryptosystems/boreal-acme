// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package api

import (
	"encoding/json"
)

// FinalizeRequest captures the body for a Finalize order request.
type FinalizeRequest struct {
	CSR          string          `json:"csr"`
	MTCLifecycle json.RawMessage `json:"mtcLifecycle,omitempty"`
}
