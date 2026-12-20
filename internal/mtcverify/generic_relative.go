// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mtcverify

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/ldp"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/boreal-acme/internal/dnsidentity"
)

func (v Verifier) verifyGenericRelative(ctx context.Context, prior Issuance,
	bundle ca.MTCBundle, match func(*x509.Certificate) bool,
) (Issuance, error) {
	if ctx == nil || ctx.Err() != nil || v.State == nil ||
		v.MaxPolicy <= 0 || v.MaxPolicy > 1<<20 {
		return Issuance{}, ErrVerify
	}
	snapshot, err := v.State.Snapshot()
	if err != nil || hex.EncodeToString(snapshot.Digest[:]) != prior.PolicyDigest {
		return Issuance{}, ErrVerify
	}
	policy, trust, err := transport.DecodeGenericTrustPolicyV1(
		snapshot.Payload, time.Now().UTC(), v.MaxPolicy)
	if err != nil || policy.PolicyVersion != snapshot.Version ||
		(policy.Distribution != "policy" &&
			policy.Distribution != "ldp-amendment-v1") ||
		policy.Purpose != x509.ExtKeyUsageServerAuth ||
		(policy.DNSName != "" &&
			!dnsidentity.EqualResponseName(policy.DNSName, v.Domain)) ||
		trust.Certificate.LogNumber != prior.LogNumber {
		return Issuance{}, ErrVerify
	}
	identity, err := certificate.GenericTrustStateIdentity(trust)
	if err != nil || identity != v.State.Identity() {
		return Issuance{}, ErrVerify
	}
	if policy.Distribution == "ldp-amendment-v1" {
		return v.verifyLDPRelative(ctx, prior, bundle, match,
			policy, trust)
	}
	verified, err := transport.OpenGenericTrust(v.State, v.MaxPolicy)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	selected, err := verified.Landmark(prior.Index)
	if err != nil || selected.Number == 0 || !selected.ExpiresAt.After(time.Now()) {
		return Issuance{}, ErrVerify
	}
	id, err := certificate.LandmarkTrustAnchorID(trust.Certificate.CAID,
		prior.LogNumber, selected.Number)
	if err != nil || !genericRelativePropertiesValid(bundle.AnchorID, id) {
		return Issuance{}, ErrVerify
	}
	der, err := parseBundle(bundle.PEM, trust.Certificate, id)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	leaf, actual, err := verified.VerifyRelative(der)
	if err != nil || actual.Number != selected.Number ||
		actual.Interval != selected.Interval ||
		!actual.ExpiresAt.Equal(selected.ExpiresAt) || !match(leaf) ||
		leaf.SerialNumber.Cmp(prior.Leaf.SerialNumber) != 0 ||
		!bytes.Equal(leaf.RawTBSCertificate, prior.Leaf.RawTBSCertificate) {
		return Issuance{}, ErrVerify
	}
	standaloneDER, err := parseBundle(prior.StandalonePEM,
		trust.Certificate, trust.Certificate.CAID)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	priorLeaf, err := verified.VerifyStandalone(standaloneDER)
	if err != nil || priorLeaf.SerialNumber.Cmp(prior.Leaf.SerialNumber) != 0 ||
		!bytes.Equal(priorLeaf.RawTBSCertificate,
			prior.Leaf.RawTBSCertificate) ||
		!v.policyStillCurrent(prior.PolicyDigest, policy.ExpiresAt) {
		return Issuance{}, ErrVerify
	}
	result := prior
	result.RelativePEM = bytes.Clone(bundle.PEM)
	result.LandmarkID = bytes.Clone(id)
	result.LandmarkNumber = selected.Number
	result.LandmarkExpires = selected.ExpiresAt
	return result, nil
}

// relativeCandidateID only supplies a syntactic ID for the first complete PEM
// parse. It has no authority until the LDP proof and checkpoint are verified.
func relativeCandidateID(input, advertised, caID []byte) ([]byte, error) {
	if len(input) == 0 || len(input) > 1<<20 {
		return nil, ErrVerify
	}
	block, _ := pem.Decode(bytes.TrimSpace(input))
	if block != nil && block.Type == "CERTIFICATE PROPERTIES" {
		id, _, err := transport.DecodeCertificateProperties(block.Bytes)
		if err != nil {
			return nil, ErrVerify
		}
		if len(id) == 0 {
			return caID, nil
		}
		return id, nil
	}
	if len(advertised) != 0 {
		return advertised, nil
	}
	return caID, nil
}

func (v Verifier) verifyLDPRelative(ctx context.Context, prior Issuance,
	bundle ca.MTCBundle, match func(*x509.Certificate) bool,
	policy transport.GenericTrustPolicyV1, trust certificate.GenericTrust,
) (Issuance, error) {
	if policy.LDP == nil ||
		!v.policyStillCurrent(prior.PolicyDigest, policy.ExpiresAt) {
		return Issuance{}, ErrVerify
	}
	candidateID, err := relativeCandidateID(bundle.PEM, bundle.AnchorID,
		trust.Certificate.CAID)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	der, err := parseBundle(bundle.PEM, trust.Certificate, candidateID)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	trust.Certificate.Now = time.Now().UTC()
	source, err := certificate.ParseGenericSource(der, trust)
	if err != nil || source.Index != prior.Index ||
		source.LogNumber != prior.LogNumber || !match(source.Leaf) ||
		source.Leaf.SerialNumber.Cmp(prior.Leaf.SerialNumber) != 0 ||
		!bytes.Equal(source.Leaf.RawTBSCertificate,
			prior.Leaf.RawTBSCertificate) {
		return Issuance{}, ErrVerify
	}
	client, err := ldp.NewClient(*policy.LDP)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	defer client.Close()
	selected, err := client.Retrieve(ctx, source, trust)
	if err != nil || selected.Number == 0 ||
		!selected.ExpiresAt.After(time.Now()) {
		return Issuance{}, ErrVerify
	}
	id, err := certificate.LandmarkTrustAnchorID(trust.Certificate.CAID,
		prior.LogNumber, selected.Number)
	if err != nil || !genericRelativePropertiesValid(bundle.AnchorID, id) {
		return Issuance{}, ErrVerify
	}
	if _, err := parseBundle(bundle.PEM, trust.Certificate, id); err != nil {
		return Issuance{}, ErrVerify
	}
	verified, err := transport.OpenGenericTrust(v.State, v.MaxPolicy)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	standaloneDER, err := parseBundle(prior.StandalonePEM,
		trust.Certificate, trust.Certificate.CAID)
	if err != nil {
		return Issuance{}, ErrVerify
	}
	priorLeaf, err := verified.VerifyStandalone(standaloneDER)
	if err != nil || priorLeaf.SerialNumber.Cmp(prior.Leaf.SerialNumber) != 0 ||
		!bytes.Equal(priorLeaf.RawTBSCertificate,
			prior.Leaf.RawTBSCertificate) ||
		!v.policyStillCurrent(prior.PolicyDigest, policy.ExpiresAt) {
		return Issuance{}, ErrVerify
	}
	result := prior
	result.RelativePEM = bytes.Clone(bundle.PEM)
	result.LandmarkID = bytes.Clone(id)
	result.LandmarkNumber = selected.Number
	result.LandmarkExpires = selected.ExpiresAt
	return result, nil
}

// Group patterns are optional selection hints. parseBundle validates their
// encoding; only the individual ID is bound to the authenticated landmark.
func genericRelativePropertiesValid(anchorID, expectedID []byte) bool {
	return len(anchorID) == 0 || bytes.Equal(anchorID, expectedID)
}
