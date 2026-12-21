// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package acme

// Account holds the ACME account response.
type Account struct {
	Contact                []string `json:"contact,omitempty"`
	Status                 Status   `json:"status"`
	OrdersURL              string   `json:"orders"`
	ExternalAccountBinding any      `json:"externalAccountBinding,omitempty"`
}

// IsValid returns true if the Account is valid.
func (a *Account) IsValid() bool {
	return a.Status == StatusValid
}
