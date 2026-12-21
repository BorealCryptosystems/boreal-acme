// Package keyutil compares public keys for path signer separation.
// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package keyutil

import (
	"bytes"
	"crypto"
)

// Equal reports if x and y are the same key.
func Equal(x, y any) bool {
	if eq, ok := x.(interface{ Equal(crypto.PublicKey) bool }); ok {
		return eq.Equal(y)
	}
	if eq, ok := x.(interface{ Equal(crypto.PrivateKey) bool }); ok {
		return eq.Equal(y)
	}

	switch xx := x.(type) {
	case []byte: // special case for symmetric keys
		yy, ok := y.([]byte)
		return ok && bytes.Equal(xx, yy)
	default:
		return false
	}
}
