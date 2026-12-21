// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package cosign

import (
	"crypto/mldsa"
	"errors"

	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/merkle"
)

var ErrSigner = errors.New("mtc cosign: ML-DSA-44 signer unavailable")

// Signature is an MTC subtree statement. Bytes contains the raw ML-DSA-44
// signature, not the C2SP note envelope.
type Signature struct {
	Name      string
	Timestamp uint64
	Bytes     []byte
}

func Verify(public *mldsa.PublicKey, signature Signature, origin string,
	start, end uint64, hash merkle.Hash,
) error {
	if public == nil ||
		public.Parameters().String() != "ML-DSA-44" ||
		len(signature.Bytes) != mldsa.MLDSA44SignatureSize {
		return ErrSigner
	}
	message, err := Message(signature.Name, origin, signature.Timestamp, start, end, hash)
	if err != nil {
		return err
	}
	return mldsa.Verify(public, message, signature.Bytes, &mldsa.Options{})
}
