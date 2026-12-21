//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/dnsidentity"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtcverify"
)

func validateMTCTrustReady(config genericACMEConfig,
	identifiers []acme.Identifier,
) (result error) {
	if !config.mtcProfile || config.MTCIssuanceOnly {
		return nil
	}
	trust, err := truststate.Open(config.MTCTrustConfig,
		config.MTCTrustAnchor, config.MTCTrustIdentity,
		config.MTCMaxPolicyBytes)
	if err != nil {
		return errGenericOrder
	}
	defer func() {
		if trust.Close() != nil {
			result = errGenericOrder
		}
	}()
	snapshot, err := trust.Snapshot()
	if err != nil {
		return errGenericOrder
	}
	if config.genericMTCTrust() {
		policy, generic, err := transport.DecodeGenericTrustPolicyV1(
			snapshot.Payload, time.Now().UTC(), config.MTCMaxPolicyBytes)
		if err != nil || policy.PolicyVersion != snapshot.Version ||
			policy.Purpose != x509.ExtKeyUsageServerAuth {
			return errGenericOrder
		}
		identity, err := certificate.GenericTrustStateIdentity(generic)
		if err != nil || identity != trust.Identity() ||
			policy.DNSName != "" && len(identifiers) != 0 &&
				(len(identifiers) != 1 ||
					!dnsidentity.EqualResponseName(identifiers[0].Value,
						policy.DNSName)) {
			return errGenericOrder
		}
		return nil
	}
	policy, _, err := transport.DecodePublicTrustPolicyV2(
		snapshot.Payload, time.Now().UTC(), config.MTCMaxPolicyBytes)
	if err != nil || policy.PolicyVersion != snapshot.Version ||
		policy.Purpose != x509.ExtKeyUsageServerAuth {
		return errGenericOrder
	}
	if policy.DNSName != "" &&
		(len(identifiers) != 0 && (len(identifiers) != 1 ||
			!dnsidentity.EqualResponseName(identifiers[0].Value,
				policy.DNSName))) {
		return errGenericOrder
	}
	return nil
}

// verifyProfileCertificate keeps the ACME order state machine common while
// applying the certificate profile selected before any network mutation.
// MTC trust is supplied independently of the ACME directory TLS connection.
func verifyProfileCertificate(ctx context.Context, session *genericACMESession,
	certificateURL string, csr *x509.CertificateRequest,
	identifiers []acme.Identifier, verifiedAt time.Time,
) (*x509.Certificate, []byte, error) {
	if session == nil || session.client == nil || csr == nil ||
		!acmeflow.ValidApprovedResourceURL(session.config.DirectoryURL,
			session.config.AllowedOrigins, certificateURL) {
		return nil, nil, errGenericOrder
	}
	if session.config.mtcProfile {
		return verifyMTCProfileCertificate(ctx, session, certificateURL,
			csr, identifiers, verifiedAt)
	}
	if verifiedAt.IsZero() {
		verifiedAt = time.Now().UTC()
	}
	leaf, intermediates, err := session.client.GetGenericCertificateContext(ctx,
		certificateURL)
	if err != nil || acmeflow.VerifyGenericCertificateAt(leaf,
		intermediates, csr, identifiers, session.certificateRoots, verifiedAt) != nil {
		return nil, nil, errGenericOrder
	}
	var chain []byte
	for _, certificate := range append([]*x509.Certificate{leaf}, intermediates...) {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: certificate.Raw,
		})...)
	}
	return leaf, chain, nil
}

func verifyMTCProfileCertificate(ctx context.Context,
	session *genericACMESession, certificateURL string,
	csr *x509.CertificateRequest, identifiers []acme.Identifier, verifiedAt time.Time,
) (leaf *x509.Certificate, representation []byte, result error) {
	config := session.config
	expected, err := acmeflow.GenericCSRIdentifiers(csr)
	if !config.mtcProfile || err != nil ||
		acmeflow.MatchGenericOrderIdentifiers(&acme.Order{
			Identifiers: identifiers,
		}, expected) != nil {
		return nil, nil, errGenericOrder
	}
	if len(identifiers) == 0 || len(identifiers) > 100 {
		return nil, nil, errGenericOrder
	}
	for _, identifier := range identifiers {
		if identifier.Type != acme.DNS {
			return nil, nil, errGenericOrder
		}
	}
	bundle, err := session.client.FetchMTCBundleContext(ctx,
		certificateURL, config.MTCMaxBundleBytes)
	if err != nil {
		var uncertain *ca.ACMEMutationOutcomeUncertainError
		var response *ca.MTCReadHTTPError
		if errors.As(err, &uncertain) ||
			(errors.As(err, &response) && response.Temporary) {
			return nil, nil, errGenericOrderPending
		}
		return nil, nil, errGenericOrder
	}
	if bundle.Pending {
		return nil, nil, errGenericOrderPending
	}
	trust, err := truststate.Open(config.MTCTrustConfig,
		config.MTCTrustAnchor, config.MTCTrustIdentity,
		config.MTCMaxPolicyBytes)
	if err != nil {
		return nil, nil, errGenericOrder
	}
	defer func() {
		if closeErr := trust.Close(); closeErr != nil {
			result = errGenericOrder
			leaf = nil
			representation = nil
		}
	}()
	verifier := genericMTCVerifier(config, trust)
	var verified mtcverify.Issuance
	if verifiedAt.IsZero() {
		verified, err = verifier.StandaloneCSR(ctx, bundle, csr)
	} else {
		verified, err = verifier.PredecessorCSR(ctx, bundle, csr, verifiedAt)
	}
	if err != nil || verified.Leaf == nil {
		return nil, nil, errGenericOrder
	}
	return verified.Leaf, verified.StandalonePEM, nil
}

func genericMTCVerifier(config genericACMEConfig,
	trust *truststate.Store,
) mtcverify.Verifier {
	if config.genericMTCTrust() {
		return mtcverify.Verifier{
			State: trust, MaxPolicy: config.MTCMaxPolicyBytes,
			Generic: true,
		}
	}
	distributionTime, _ := time.ParseDuration(config.MTCDistributionTime)
	checkpointAge, _ := time.ParseDuration(config.MTCMaxCheckpointAge)
	futureSkew, _ := time.ParseDuration(config.MTCMaxFutureSkew)
	return mtcverify.Verifier{
		State:     trust,
		MaxPolicy: config.MTCMaxPolicyBytes,
		Distribution: transport.PublicDistributionClient{
			State: trust, Timeout: distributionTime,
			MaxPolicyBytes:      config.MTCMaxPolicyBytes,
			MaxCheckpointBytes:  config.MTCMaxCheckpointBytes,
			MaxLandmarkBytes:    config.MTCMaxLandmarkBytes,
			MaxActiveLandmarks:  config.MTCMaxActiveLandmarks,
			MaxTileRequests:     config.MTCMaxTileRequests,
			MaxEntryBundleBytes: config.MTCMaxEntryBytes,
			MaxCheckpointAge:    checkpointAge,
			MaxFutureSkew:       futureSkew,
		},
	}
}
