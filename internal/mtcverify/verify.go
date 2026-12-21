// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package mtcverify authenticates ACME MTC representations using an
// independently pinned policy. The C2SP profile checks CA and mirror
// data. Generic policies select standalone, pinned landmark or LDP verification.
package mtcverify

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"time"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/dnsidentity"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/certificate"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/transport"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/truststate"
)

var ErrVerify = errors.New("MTC certificate is not trusted for the subscriber")

type Verifier struct {
	State        *truststate.Store
	Distribution transport.PublicDistributionClient
	Domain       string
	MaxPolicy    int
	Generic      bool
}

type Issuance struct {
	StandalonePEM   []byte
	RelativePEM     []byte
	Leaf            *x509.Certificate
	Serial          string
	TBSDigest       string
	PolicyDigest    string
	LogNumber       uint16
	Index           uint64
	LandmarkID      []byte
	LandmarkNumber  uint64
	LandmarkExpires time.Time
}

func (v Verifier) Standalone(ctx context.Context, bundle ca.MTCBundle,
	signer crypto.Signer,
) (Issuance, error) {
	if signer == nil || v.Domain == "" {
		return Issuance{}, ErrVerify
	}
	return v.verifyStandalone(ctx, bundle, time.Time{}, func(leaf *x509.Certificate) bool {
		return matchesIdentity(leaf, signer, v.Domain)
	})
}

// StandaloneCSR verifies a standalone MTC against a caller supplied signed
// CSR, including every DNS identifier. It has no dependency on the local web
// server or possession of the subject private key.
func (v Verifier) StandaloneCSR(ctx context.Context, bundle ca.MTCBundle,
	csr *x509.CertificateRequest,
) (Issuance, error) {
	return v.standaloneCSR(ctx, bundle, csr, time.Time{})
}

// PredecessorCSR is restricted to a recorded renewal or rekey. The caller
// must also match the verified DER digest against the saved operation.
func (v Verifier) PredecessorCSR(ctx context.Context, bundle ca.MTCBundle, csr *x509.CertificateRequest, at time.Time) (Issuance, error) {
	if at.IsZero() || at.After(time.Now()) {
		return Issuance{}, ErrVerify
	}
	return v.standaloneCSR(ctx, bundle, csr, at)
}

// Predecessor authenticates a locally retained predecessor for a pending
// order. It never authorizes installation or a fresh renewal.
func (v Verifier) Predecessor(ctx context.Context, bundle ca.MTCBundle, signer crypto.Signer, at time.Time) (Issuance, error) {
	if signer == nil || v.Domain == "" || at.IsZero() || at.After(time.Now()) {
		return Issuance{}, ErrVerify
	}
	return v.verifyStandalone(ctx, bundle, at, func(leaf *x509.Certificate) bool {
		return matchesIdentity(leaf, signer, v.Domain)
	})
}

func (v Verifier) standaloneCSR(ctx context.Context, bundle ca.MTCBundle, csr *x509.CertificateRequest, at time.Time) (Issuance, error) {
	names, err := dnsidentity.CSRNames(csr)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	if len(names) == 1 {
		v.Domain = names[0]
	} else {
		v.Domain = ""
	}
	return v.verifyStandalone(ctx, bundle, at, func(leaf *x509.Certificate) bool {
		return matchesCSRIdentity(leaf, csr)
	})
}

// Only leaf expiry is historical. The trust policy, issuer, revocation
// checks and proof verification always use current time.
func predecessorValidAt(leaf *x509.Certificate, at time.Time) bool {
	return leaf != nil && (at.IsZero() || (!at.Before(leaf.NotBefore) && at.Before(leaf.NotAfter) && !at.After(time.Now())))
}

func (v Verifier) verifyStandalone(ctx context.Context, bundle ca.MTCBundle, at time.Time,
	match func(*x509.Certificate) bool,
) (Issuance, error) {
	if v.Generic {
		return v.verifyGenericStandalone(ctx, bundle, at, match)
	}
	policy, trust, digest, err := v.policy()
	if err != nil || bundle.Pending || match == nil ||
		len(bundle.AnchorID) != 0 && !bytes.Equal(bundle.AnchorID, trust.CAID) ||
		len(bundle.AnchorID) == 0 && len(bundle.Groups) != 0 {
		return Issuance{}, ErrVerify
	}
	der, err := parseBundle(bundle.PEM, trust, trust.CAID)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	verified, err := v.Distribution.OpenTrust(ctx)
	if err != nil {
		return Issuance{}, err
	}
	var leaf *x509.Certificate
	if at.IsZero() {
		leaf, err = verified.VerifyStandalone(der)
	} else {
		current, readErr := verified.CurrentTrust()
		if readErr != nil {
			return Issuance{}, ErrVerify
		}
		leaf, err = certificate.VerifyStandaloneForLifecycle(der, current)
	}
	if err != nil || !predecessorValidAt(leaf, at) || !match(leaf) {
		return Issuance{}, ErrVerify
	}
	if _, err := verified.CurrentTrust(); err != nil ||
		!v.policyStillCurrent(digest, policy.ExpiresAt) {
		return Issuance{}, ErrVerify
	}
	log, index, serial, tbs, err := emission(leaf)
	if err != nil || log != trust.LogNumber {
		return Issuance{}, ErrVerify
	}
	return Issuance{
		StandalonePEM: bytes.Clone(bundle.PEM), Leaf: leaf,
		Serial: serial, TBSDigest: tbs, PolicyDigest: digest,
		LogNumber: log, Index: index,
	}, nil
}

// Generic verification uses only the authority policy pinned in truststate.
// It does not infer cosigners, quorum or landmarks from ACME metadata.
func (v Verifier) verifyGenericStandalone(ctx context.Context,
	bundle ca.MTCBundle, at time.Time, match func(*x509.Certificate) bool,
) (Issuance, error) {
	if ctx == nil || ctx.Err() != nil || v.State == nil || match == nil ||
		v.MaxPolicy <= 0 || v.MaxPolicy > 1<<20 || bundle.Pending {
		return Issuance{}, ErrVerify
	}
	snapshot, err := v.State.Snapshot()
	if err != nil {
		return Issuance{}, ErrVerify
	}
	policy, trust, err := transport.DecodeGenericTrustPolicyV1(
		snapshot.Payload, time.Now().UTC(), v.MaxPolicy)
	if err != nil || policy.PolicyVersion != snapshot.Version ||
		policy.Purpose != x509.ExtKeyUsageServerAuth ||
		(policy.DNSName != "" &&
			!dnsidentity.EqualResponseName(policy.DNSName, v.Domain)) {
		return Issuance{}, ErrVerify
	}
	identity, err := certificate.GenericTrustStateIdentity(trust)
	if err != nil || identity != v.State.Identity() ||
		len(bundle.AnchorID) != 0 && !bytes.Equal(bundle.AnchorID, trust.Certificate.CAID) {
		return Issuance{}, ErrVerify
	}
	der, err := parseBundle(bundle.PEM, trust.Certificate,
		trust.Certificate.CAID)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	verified, err := transport.OpenGenericTrust(v.State, v.MaxPolicy)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	var leaf *x509.Certificate
	if at.IsZero() {
		leaf, err = verified.VerifyStandalone(der)
	} else {
		trust.Certificate.Now = time.Now().UTC()
		leaf, err = certificate.VerifyStandaloneForLifecycleWithPolicy(der, trust)
	}
	if err != nil || !predecessorValidAt(leaf, at) || !match(leaf) ||
		!v.policyStillCurrent(hex.EncodeToString(snapshot.Digest[:]),
			policy.ExpiresAt) {
		return Issuance{}, ErrVerify
	}
	log, index, serial, tbs, err := emission(leaf)
	if err != nil || log != trust.Certificate.LogNumber {
		return Issuance{}, ErrVerify
	}
	return Issuance{
		StandalonePEM: bytes.Clone(bundle.PEM), Leaf: leaf,
		Serial: serial, TBSDigest: tbs,
		PolicyDigest: hex.EncodeToString(snapshot.Digest[:]),
		LogNumber:    log, Index: index,
	}, nil
}

func (v Verifier) Relative(ctx context.Context, prior Issuance,
	bundle ca.MTCBundle, signer crypto.Signer,
) (Issuance, error) {
	if signer == nil || v.Domain == "" {
		return Issuance{}, ErrVerify
	}
	return v.verifyRelative(ctx, prior, bundle, func(leaf *x509.Certificate) bool {
		return matchesIdentity(leaf, signer, v.Domain)
	})
}

// RelativeCSR binds an optional landmark-relative representation to the
// previously verified standalone, signed CSR and authenticated landmark.
// It does not require possession of the CSR subject private key.
func (v Verifier) RelativeCSR(ctx context.Context, prior Issuance,
	bundle ca.MTCBundle, csr *x509.CertificateRequest,
) (Issuance, error) {
	names, err := dnsidentity.CSRNames(csr)
	if err != nil || !matchesCSRIdentity(prior.Leaf, csr) {
		return Issuance{}, ErrVerify
	}
	if len(names) == 1 {
		v.Domain = names[0]
	} else {
		v.Domain = ""
	}
	return v.verifyRelative(ctx, prior, bundle, func(leaf *x509.Certificate) bool {
		return matchesCSRIdentity(leaf, csr)
	})
}

func (v Verifier) verifyRelative(ctx context.Context, prior Issuance,
	bundle ca.MTCBundle, match func(*x509.Certificate) bool,
) (Issuance, error) {
	if prior.Leaf == nil || len(prior.StandalonePEM) == 0 ||
		bundle.Pending || match == nil || len(bundle.PEM) == 0 {
		return Issuance{}, ErrVerify
	}
	log, index, serial, tbs, err := emission(prior.Leaf)
	if err != nil || log != prior.LogNumber || index != prior.Index ||
		serial != prior.Serial || tbs != prior.TBSDigest ||
		prior.PolicyDigest == "" {
		return Issuance{}, ErrVerify
	}
	if v.Generic {
		return v.verifyGenericRelative(ctx, prior, bundle, match)
	}
	policy, trust, digest, err := v.policy()
	if err != nil || digest != prior.PolicyDigest ||
		trust.LogNumber != prior.LogNumber {
		return Issuance{}, ErrVerify
	}
	subtree, err := v.Distribution.FetchTrustedSubtree(ctx, prior.Index)
	if err != nil {
		return Issuance{}, err
	}
	landmark, expiresAt, err := subtree.Landmark()
	if err != nil || !expiresAt.After(time.Now()) {
		return Issuance{}, ErrVerify
	}
	id, err := certificate.LandmarkTrustAnchorID(trust.CAID,
		trust.LogNumber, landmark)
	if err != nil || !relativePropertiesValid(bundle.AnchorID, bundle.Groups,
		id, subtree.VerifyProperties) {
		return Issuance{}, ErrVerify
	}
	relativeDER, err := parseBundle(bundle.PEM, trust, id)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	leaf, err := subtree.Verify(relativeDER)
	if err != nil || !match(leaf) ||
		leaf.SerialNumber.Cmp(prior.Leaf.SerialNumber) != 0 ||
		!bytes.Equal(leaf.RawTBSCertificate,
			prior.Leaf.RawTBSCertificate) {
		return Issuance{}, ErrVerify
	}
	standaloneDER, err := parseBundle(prior.StandalonePEM, trust, trust.CAID)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	priorLeaf, err := subtree.VerifyStandalone(standaloneDER)
	if err != nil || priorLeaf.SerialNumber.Cmp(prior.Leaf.SerialNumber) != 0 ||
		!bytes.Equal(priorLeaf.RawTBSCertificate,
			prior.Leaf.RawTBSCertificate) {
		return Issuance{}, ErrVerify
	}
	current, err := subtree.CurrentTrust()
	if err != nil || !currentRevocationFresh(current) ||
		!v.policyStillCurrent(digest, policy.ExpiresAt) {
		return Issuance{}, ErrVerify
	}
	result := prior
	result.RelativePEM = bytes.Clone(bundle.PEM)
	result.LandmarkID = bytes.Clone(id)
	result.LandmarkNumber = landmark
	result.LandmarkExpires = expiresAt
	return result, nil
}

// The draft properties are advisory. A supplied ID or group must agree with
// the trusted subtree, while absent groups leave the cryptographic proof below
// as the authority for the relative certificate.
func relativePropertiesValid(anchorID []byte, groups [][]byte, expectedID []byte,
	verifyGroups func([]byte, [][]byte) error,
) bool {
	if len(anchorID) != 0 && !bytes.Equal(anchorID, expectedID) {
		return false
	}
	if len(groups) == 0 {
		return true
	}
	return len(anchorID) != 0 && verifyGroups(anchorID, groups) == nil
}

func (v Verifier) policy() (transport.PublicTrustPolicyV2,
	certificate.Trust, string, error,
) {
	if v.State == nil || v.Distribution.State != v.State ||
		v.MaxPolicy <= 0 || v.MaxPolicy > 1<<20 {
		return transport.PublicTrustPolicyV2{}, certificate.Trust{}, "", ErrVerify
	}
	snapshot, err := v.State.Snapshot()
	if err != nil {
		return transport.PublicTrustPolicyV2{}, certificate.Trust{}, "", err
	}
	policy, trust, err := transport.DecodePublicTrustPolicyV2(
		snapshot.Payload, time.Now().UTC(), v.MaxPolicy)
	if err != nil || policy.PolicyVersion != snapshot.Version ||
		policy.Purpose != x509.ExtKeyUsageServerAuth ||
		(policy.DNSName != "" &&
			!dnsidentity.EqualResponseName(policy.DNSName, v.Domain)) {
		return transport.PublicTrustPolicyV2{}, certificate.Trust{}, "", ErrVerify
	}
	return policy, trust, hex.EncodeToString(snapshot.Digest[:]), nil
}

func (v Verifier) policyStillCurrent(digest string, expiresAt int64) bool {
	if v.State == nil {
		return false
	}
	snapshot, err := v.State.Snapshot()
	return err == nil && hex.EncodeToString(snapshot.Digest[:]) == digest &&
		policyActiveAt(expiresAt, time.Now())
}

func policyActiveAt(expiresAt int64, now time.Time) bool {
	return now.Before(time.Unix(expiresAt, 0))
}

func matchesIdentity(leaf *x509.Certificate, signer crypto.Signer,
	domain string,
) bool {
	if leaf == nil || signer == nil || domain == "" ||
		!dnsidentity.LeafMatchesNames(leaf, []string{domain}) {
		return false
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	return err == nil && bytes.Equal(public, leaf.RawSubjectPublicKeyInfo)
}

func matchesCSRIdentity(leaf *x509.Certificate, csr *x509.CertificateRequest) bool {
	names, err := dnsidentity.CSRNames(csr)
	if err != nil || leaf == nil || leaf.IsCA ||
		!bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) ||
		!dnsidentity.LeafMatchesNames(leaf, names) {
		return false
	}
	return true
}

func emission(leaf *x509.Certificate) (uint16, uint64, string,
	string, error,
) {
	if leaf == nil || leaf.SerialNumber == nil ||
		leaf.SerialNumber.Sign() <= 0 || leaf.SerialNumber.BitLen() > 64 ||
		len(leaf.RawTBSCertificate) == 0 {
		return 0, 0, "", "", ErrVerify
	}
	serial := leaf.SerialNumber.Uint64()
	log := uint16(serial >> 48)
	if log == 0 {
		return 0, 0, "", "", ErrVerify
	}
	tbs := sha256.Sum256(leaf.RawTBSCertificate)
	return log, serial & (1<<48 - 1), leaf.SerialNumber.String(),
		hex.EncodeToString(tbs[:]), nil
}

func currentRevocationFresh(trust certificate.Trust) bool {
	switch trust.Revocation {
	case certificate.RevocationByPolicyNotRequired:
		return len(trust.CRLDER) == 0
	case certificate.RevocationCRLRequired:
		if len(trust.CRLDER) == 0 {
			return false
		}
		crl, err := x509.ParseRevocationList(trust.CRLDER)
		return err == nil && !crl.ThisUpdate.After(time.Now()) &&
			crl.NextUpdate.After(time.Now())
	default:
		return false
	}
}

func parseBundle(input []byte, trust certificate.Trust,
	expectedID []byte,
) ([]byte, error) {
	if len(input) == 0 || len(input) > 1<<20 ||
		len(expectedID) == 0 || trust.Limits.MaxCertificateBytes <= 0 {
		return nil, ErrVerify
	}
	var leaf []byte
	chainIndex := 0
	propertiesSeen := false
	for len(bytes.TrimSpace(input)) != 0 {
		input = bytes.TrimSpace(input)
		if !bytes.HasPrefix(input, []byte("-----BEGIN ")) {
			return nil, ErrVerify
		}
		block, rest := pem.Decode(input)
		if block == nil || len(block.Headers) != 0 {
			return nil, ErrVerify
		}
		input = rest
		switch block.Type {
		case "CERTIFICATE PROPERTIES":
			if propertiesSeen || leaf != nil {
				return nil, ErrVerify
			}
			anchor, _, err := transport.DecodeCertificateProperties(block.Bytes)
			if err != nil || len(anchor) != 0 && !bytes.Equal(anchor, expectedID) {
				return nil, ErrVerify
			}
			propertiesSeen = true
		case "CERTIFICATE":
			if len(block.Bytes) == 0 {
				return nil, ErrVerify
			}
			if leaf == nil {
				if len(block.Bytes) > trust.Limits.MaxCertificateBytes {
					return nil, ErrVerify
				}
				leaf = bytes.Clone(block.Bytes)
				continue
			}
			var expected []byte
			if chainIndex == 0 {
				expected = trust.CACertificateDER
			} else if chainIndex-1 < len(trust.IntermediateDER) {
				expected = trust.IntermediateDER[chainIndex-1]
			}
			if len(expected) == 0 || !bytes.Equal(block.Bytes, expected) {
				return nil, ErrVerify
			}
			chainIndex++
		default:
			return nil, ErrVerify
		}
	}
	if leaf == nil ||
		trust.Mode == certificate.TrustPKIX &&
			chainIndex != 1+len(trust.IntermediateDER) {
		return nil, ErrVerify
	}
	return leaf, nil
}
