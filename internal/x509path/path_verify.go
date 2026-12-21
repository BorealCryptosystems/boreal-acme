// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package x509path

import (
	"crypto/x509"
	"errors"
	"time"
)

// ErrChain means that a certificate path or its revocation evidence cannot be
// accepted under the supplied trust anchor and policy.
var ErrChain = errors.New("invalid composite certificate chain")

// ChainOptions supplies policy inputs to both chain verifiers. MaxCertificates
// counts the anchor in VerifyChain and all parsed certificates, including
// repeated anchors in signer paths, in VerifyChainWithRevocation. MaxCRLs
// counts all complete and delta CRLs. An empty PolicyOIDs list
// means any certificate policy is acceptable, subject to constraints in the
// signed path. A nonempty PolicyOIDs list requires an explicit matching policy.
// MaxNameWork bounds name/subtree comparisons across the path; exhaustion
// rejects the path. The three policy flags default to false.
type ChainOptions struct {
	Time                  time.Time
	Purpose               x509.ExtKeyUsage
	DERLimits             DERLimits
	MaxCertificates       int
	MaxCRLs               int
	PolicyOIDs            []x509.OID
	RequireExplicitPolicy bool
	InhibitPolicyMapping  bool
	InhibitAnyPolicy      bool
	MaxPolicyWork         int
	MaxNameWork           int
}
