// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
)

func guessOpaqueSigner(key crypto.PrivateKey) crypto.PrivateKey {
	switch k := key.(type) {
	case []byte, *ecdsa.PrivateKey, *rsa.PrivateKey, ed25519.PrivateKey, *mldsa.PrivateKey:
		return key
	case crypto.Signer:
		return NewOpaqueSigner(k)
	default:
		return key
	}
}

// guessSignatureAlgorithm returns the signature algorithm for a given private key.
func guessSignatureAlgorithm(key crypto.PrivateKey) SignatureAlgorithm {
	switch k := key.(type) {
	case []byte:
		return DefaultOctSigAlgorithm
	case *ecdsa.PrivateKey:
		return SignatureAlgorithm(getECAlgorithm(k.Curve))
	case *rsa.PrivateKey:
		return DefaultRSASigAlgorithm
	case ed25519.PrivateKey:
		return EdDSA
	case *mldsa.PrivateKey:
		return SignatureAlgorithm(getMLDSAAlgorithm(k.PublicKey()))
	case crypto.Signer:
		return guessSignatureAlgorithmFromPublicKey(k.Public())
	case OpaqueSigner:
		if algs := k.Algs(); len(algs) > 0 {
			return algs[0]
		}
		if pub := k.Public(); pub != nil && pub.Key != nil {
			return guessSignatureAlgorithmFromPublicKey(pub.Key)
		}
	}
	return ""
}

func guessSignatureAlgorithmFromPublicKey(key crypto.PublicKey) SignatureAlgorithm {
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return SignatureAlgorithm(getECAlgorithm(k.Curve))
	case *rsa.PublicKey:
		return DefaultRSASigAlgorithm
	case ed25519.PublicKey:
		return EdDSA
	case *mldsa.PublicKey:
		return SignatureAlgorithm(getMLDSAAlgorithm(k))
	default:
		return ""
	}
}

// getECAlgorithm returns the JWA algorithm name for the given elliptic curve.
// If the curve is not supported it will return an empty string.
//
// Supported curves are P-256, P-384, and P-521.
func getECAlgorithm(crv elliptic.Curve) string {
	switch crv.Params().Name {
	case P256:
		return ES256
	case P384:
		return ES384
	case P521:
		return ES512
	default:
		return ""
	}
}

func getMLDSAAlgorithm(key *mldsa.PublicKey) string {
	switch key.Parameters() {
	case mldsa.MLDSA44():
		return MLDSA44
	case mldsa.MLDSA65():
		return MLDSA65
	case mldsa.MLDSA87():
		return MLDSA87
	default:
		return ""
	}
}
