//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/dnsidentity"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/certificate"
)

// fetchUnverifiedStandalone inspects syntax and CSR binding only. Its output
// must never be accepted as a trusted MTC or installed as a credential.
func fetchUnverifiedStandalone(ctx context.Context, session *genericACMESession,
	certificateURL string, csr *x509.CertificateRequest,
) ([]byte, error) {
	if session == nil || session.client == nil || !session.config.MTCIssuanceOnly ||
		csr == nil || !acmeflow.ValidApprovedResourceURL(
		session.config.DirectoryURL, session.config.AllowedOrigins,
		certificateURL) {
		return nil, errGenericOrder
	}
	bundle, err := session.client.FetchMTCBundleContext(ctx, certificateURL,
		session.config.MTCMaxBundleBytes)
	if err != nil {
		var temporary *ca.MTCReadHTTPError
		if errors.As(err, &temporary) && temporary.Temporary {
			return nil, errGenericOrderPending
		}
		return nil, errGenericOrder
	}
	if bundle.Pending {
		return nil, errGenericOrderPending
	}
	if err := inspectUnverifiedStandalone(bundle.PEM, csr,
		session.config.MTCMaxCosignatures); err != nil {
		return nil, errGenericOrder
	}
	return bundle.PEM, nil
}

func inspectUnverifiedStandalone(input []byte, csr *x509.CertificateRequest,
	maxCosignatures int,
) error {
	if maxCosignatures < 1 || maxCosignatures > maxIssuanceOnlyCosignatures ||
		len(input) == 0 || len(input) > 1<<20 || csr == nil ||
		csr.CheckSignature() != nil {
		return errGenericOrder
	}
	// The default proof budget assumes two signers. For syntax
	// inspection, bound proof bytes by the leaf and count all wire entries.
	limits := certificate.DefaultLimits()
	limits.MaxCosignatures = maxCosignatures
	limits.MaxProofBytes = limits.MaxCertificateBytes
	var leaf *x509.Certificate
	propertiesSeen := false
	for len(bytes.TrimSpace(input)) != 0 {
		block, rest := pem.Decode(bytes.TrimSpace(input))
		if block == nil || len(block.Headers) != 0 {
			return errGenericOrder
		}
		input = rest
		switch block.Type {
		case "CERTIFICATE PROPERTIES":
			if propertiesSeen || leaf != nil {
				return errGenericOrder
			}
			propertiesSeen = true
		case "CERTIFICATE":
			if leaf != nil {
				continue
			}
			representation, err := certificate.ParseRepresentation(block.Bytes, limits)
			if err != nil || representation != certificate.RepresentationStandalone {
				return errGenericOrder
			}
			leaf, err = x509.ParseCertificate(block.Bytes)
			if err != nil {
				return errGenericOrder
			}
		default:
			return errGenericOrder
		}
	}
	if leaf == nil || leaf.IsCA ||
		!bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
		return errGenericOrder
	}
	names, err := dnsidentity.CSRNames(csr)
	if err != nil || !dnsidentity.LeafMatchesNames(leaf, names) {
		return errGenericOrder
	}
	return nil
}
