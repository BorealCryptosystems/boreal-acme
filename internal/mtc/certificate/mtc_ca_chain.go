// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package certificate

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"math/big"

	"github.com/BorealCryptosystems/boreal-acme/internal/keyutil"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtc"
	"github.com/BorealCryptosystems/boreal-acme/internal/x509path"
)

var mldsa44AlgorithmOID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}

// ValidateRevocationIssuer checks that a configured CA certificate delegates
// MTC signing and CRL signing to the pinned CA key. It does not establish a
// trust chain; the caller must obtain this certificate from trusted config.
func ValidateRevocationIssuer(der, caID []byte,
	public *mldsa.PublicKey,
) (*x509.Certificate, error) {
	if !standaloneAvailable || public == nil || len(der) == 0 {
		return nil, ErrCertificate
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil || !ca.IsCA || !ca.BasicConstraintsValid ||
		ca.KeyUsage&x509.KeyUsageCRLSign == 0 ||
		ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, ErrCertificate
	}
	name, err := IssuerName(caID)
	if err != nil || !bytes.Equal(ca.RawSubject, name) {
		return nil, ErrCertificate
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil || !bytes.Equal(ca.RawSubjectPublicKeyInfo, spki) {
		return nil, ErrCertificate
	}
	count := 0
	for _, extension := range ca.Extensions {
		if extension.Id.Equal(mtc.CertificationAuthoritySHA256OID()) {
			count++
			if !extension.Critical || !validMTCACapability(extension.Value, nil) {
				return nil, ErrCertificate
			}
		}
	}
	if count != 1 {
		return nil, ErrCertificate
	}
	for _, oid := range ca.UnhandledCriticalExtensions {
		if !oid.Equal(mtc.CertificationAuthoritySHA256OID()) {
			return nil, ErrCertificate
		}
	}
	return ca, nil
}

// No certificate in the PKIX path may sign a TBSCertificate with the MTC
// checkpoint cosigner key. The first certificate is included only when the
// path contains a self-signed MTC CA certificate.
func mtcPathSignerKeysDistinct(chain []*x509.Certificate, public *mldsa.PublicKey) bool {
	if len(chain) == 0 || public == nil {
		return false
	}
	signers := chain
	if len(chain) > 1 {
		signers = chain[1:]
	}
	for _, signer := range signers {
		if signer == nil || keyutil.Equal(signer.PublicKey, public) {
			return false
		}
	}
	return true
}

func validCAChain(leaf *x509.Certificate, trust Trust,
	allowExpiredLeaf bool,
) bool {
	ca, err := x509.ParseCertificate(trust.CACertificateDER)
	if err != nil || !ca.IsCA || !ca.BasicConstraintsValid ||
		ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return false
	}
	if trust.Revocation == RevocationCRLRequired &&
		ca.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return false
	}
	name, err := IssuerName(trust.CAID)
	if err != nil || !bytes.Equal(ca.RawSubject, name) ||
		!bytes.Equal(leaf.RawIssuer, ca.RawSubject) {
		return false
	}
	actualSPKI, err := x509.MarshalPKIXPublicKey(trust.CAPublic)
	if err != nil || !bytes.Equal(actualSPKI, ca.RawSubjectPublicKeyInfo) {
		return false
	}
	extensionCount := 0
	for _, extension := range ca.Extensions {
		if !extension.Id.Equal(mtc.CertificationAuthoritySHA256OID()) {
			continue
		}
		extensionCount++
		if !extension.Critical || !validMTCACapability(extension.Value,
			leaf.SerialNumber) {
			return false
		}
	}
	if extensionCount != 1 {
		return false
	}
	// Go does not know the draft MTC CA extension. Remove only this already
	// validated critical extension from the parsed copy used for CA path
	// validation. The signed DER and all other critical extensions remain.
	validatedCA := *ca
	validatedCA.UnhandledCriticalExtensions = nil
	for _, oid := range ca.UnhandledCriticalExtensions {
		if !oid.Equal(mtc.CertificationAuthoritySHA256OID()) {
			validatedCA.UnhandledCriticalExtensions = append(
				validatedCA.UnhandledCriticalExtensions, oid)
		}
	}
	intermediates := x509.NewCertPool()
	for _, encoded := range trust.IntermediateDER {
		certificate, err := x509.ParseCertificate(encoded)
		if err != nil {
			return false
		}
		intermediates.AddCert(certificate)
	}
	chains, err := validatedCA.Verify(x509.VerifyOptions{
		Roots: trust.Roots, Intermediates: intermediates,
		CurrentTime: trust.Now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return false
	}
	policy := x509path.ChainOptions{
		Time: trust.Now, Purpose: trust.Purpose,
		DERLimits: x509path.DERLimits{
			MaxBytes:    trust.MaxChainBytes,
			MaxDepth:    trust.Limits.MaxASN1Depth,
			MaxElements: trust.Limits.MaxASN1Elements,
		},
		MaxNameWork:   trust.MaxNameWork,
		MaxPolicyWork: trust.MaxPolicyWork,
	}
	for _, chain := range chains {
		if !mtcPathSignerKeysDistinct(chain, trust.CAPublic) {
			continue
		}
		if len(chain)+1 > trust.MaxChainCertificates {
			continue
		}
		var pathErr error
		if allowExpiredLeaf {
			pathErr = x509path.CheckExternallyVerifiedMTCLeafPathForLifecycle(
				leaf, chain, policy)
		} else {
			pathErr = x509path.CheckExternallyVerifiedMTCLeafPath(
				leaf, chain, policy)
		}
		if pathErr != nil {
			continue
		}
		return true
	}
	return false
}

func validMTCACapability(encoded []byte, serial *big.Int) bool {
	fields, err := rawFields(encoded)
	if err != nil || len(fields) != 3 {
		return false
	}
	algorithm, err := asn1.Marshal(struct{ OID asn1.ObjectIdentifier }{
		OID: mldsa44AlgorithmOID,
	})
	if err != nil || !bytes.Equal(fields[0], algorithm) {
		return false
	}
	var minSerial *big.Int
	var maxSerial *big.Int
	if rest, err := asn1.Unmarshal(fields[1], &minSerial); err != nil ||
		len(rest) != 0 || minSerial == nil {
		return false
	}
	if rest, err := asn1.Unmarshal(fields[2], &maxSerial); err != nil ||
		len(rest) != 0 || maxSerial == nil {
		return false
	}
	first := new(big.Int).Lsh(big.NewInt(1), 48)
	last := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 64),
		big.NewInt(1))
	if minSerial.Cmp(first) < 0 || maxSerial.Cmp(last) > 0 ||
		minSerial.Cmp(maxSerial) > 0 {
		return false
	}
	return serial == nil || serial.Cmp(minSerial) >= 0 &&
		serial.Cmp(maxSerial) <= 0
}
