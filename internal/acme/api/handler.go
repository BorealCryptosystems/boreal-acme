// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package api

type Meta struct {
	TermsOfService          string                  `json:"termsOfService,omitempty"`
	Website                 string                  `json:"website,omitempty"`
	CaaIdentities           []string                `json:"caaIdentities,omitempty"`
	ExternalAccountRequired bool                    `json:"externalAccountRequired,omitempty"`
	Profiles                map[string]string       `json:"profiles,omitempty"`
	BigfootMTCLifecycle     *MTCLifecycleCapability `json:"bigfootMtcLifecycle,omitempty"`
}

// MTCLifecycleCapability advertises the experimental Bigfoot CA ACME
// extension only while the selected issuer can validate its old-key proof.
type MTCLifecycleCapability struct {
	Version    int      `json:"version"`
	Operations []string `json:"operations"`
}

// Directory represents an ACME directory for configuring clients.
type Directory struct {
	NewNonce    string `json:"newNonce"`
	NewAccount  string `json:"newAccount"`
	NewOrder    string `json:"newOrder"`
	NewAuthz    string `json:"newAuthz,omitempty"`
	RevokeCert  string `json:"revokeCert"`
	KeyChange   string `json:"keyChange"`
	RenewalInfo string `json:"renewalInfo,omitempty"`
	Meta        *Meta  `json:"meta,omitempty"`
}
