// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package jose

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"errors"
)

func slhTokenSubjectVerifier(key any, algorithm SignatureAlgorithm) (any, error) {
	switch public := key.(type) {
	case ed25519.PublicKey:
		if algorithm == EdDSA {
			return public, nil
		}
	case *ecdsa.PublicKey:
		switch public.Curve.Params().Name {
		case P256:
			if algorithm == ES256 {
				return public, nil
			}
		case P384:
			if algorithm == ES384 {
				return public, nil
			}
		case P521:
			if algorithm == ES512 {
				return public, nil
			}
		}
	case *rsa.PublicKey:
		switch algorithm {
		case RS256, RS384, RS512, PS256, PS384, PS512:
			return public, nil
		}
	case *mldsa.PublicKey:
		if algorithm == SignatureAlgorithm(getMLDSAAlgorithm(public)) {
			return public, nil
		}
	}
	return nil, errors.New("unsupported subject key or JOSE algorithm")
}
