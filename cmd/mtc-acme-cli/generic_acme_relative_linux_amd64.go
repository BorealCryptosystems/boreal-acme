//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/acme"
	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/truststate"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtcverify"
)

// This command reads only existing resources. An optional representation can
// fail independently of the already valid standalone order.
type genericMTCRelativeOutput struct {
	OperationID       string `json:"operationID"`
	Status            string `json:"status"`
	StandalonePEM     string `json:"mtcStandalonePEM"`
	RelativePEM       string `json:"mtcRelativePEM,omitempty"`
	LandmarkID        string `json:"landmarkID,omitempty"`
	LandmarkNumber    uint64 `json:"landmarkNumber,omitempty"`
	LandmarkExpiresAt string `json:"landmarkExpiresAt,omitempty"`
	RetryAfterSeconds int64  `json:"retryAfterSeconds,omitempty"`
}

func readGenericMTCRelative(ctx context.Context, session *genericACMESession,
	operationID string, output io.Writer,
) (result error) {
	if ctx == nil || session == nil || !session.config.mtcProfile ||
		output == nil {
		return errGenericOrder
	}
	state, err := session.store.ReadOrderState(operationID)
	if err != nil || state.Valid == nil ||
		state.Identity.AccountURL != session.record.AccountURL ||
		state.Valid.CertificateURL == "" ||
		!acmeflow.ValidApprovedResourceURL(session.config.DirectoryURL,
			session.config.AllowedOrigins, state.Valid.URL) ||
		!acmeflow.ValidApprovedResourceURL(session.config.DirectoryURL,
			session.config.AllowedOrigins, state.Valid.CertificateURL) {
		return errGenericOrder
	}
	order, err := session.client.GetGenericOrderContext(ctx, state.Valid.URL)
	if err != nil || validateGenericOrderSnapshot(state, order) != nil ||
		order.Status != acme.StatusValid ||
		order.CertificateURL != state.Valid.CertificateURL {
		return errGenericOrder
	}
	csr, err := x509.ParseCertificateRequest(state.Identity.CSRDER)
	if err != nil || csr.CheckSignature() != nil {
		return errGenericOrder
	}
	identifiers, err := acmeflow.GenericCSRIdentifiers(csr)
	if err != nil || validateMTCTrustReady(session.config, identifiers) != nil {
		return errGenericOrder
	}
	primary, err := session.client.FetchMTCBundleContext(ctx,
		state.Valid.CertificateURL, session.config.MTCMaxBundleBytes)
	if err != nil {
		var uncertain *ca.ACMEMutationOutcomeUncertainError
		var response *ca.MTCReadHTTPError
		if errors.As(err, &uncertain) ||
			(errors.As(err, &response) && response.Temporary) {
			return errGenericOrderPending
		}
		return errGenericOrder
	}
	if primary.Pending {
		return errGenericOrderPending
	}
	trust, err := truststate.Open(session.config.MTCTrustConfig,
		session.config.MTCTrustAnchor, session.config.MTCTrustIdentity,
		session.config.MTCMaxPolicyBytes)
	if err != nil {
		return errGenericOrder
	}
	defer func() {
		if trust.Close() != nil {
			result = errors.Join(result, errGenericOrder)
		}
	}()
	verifier := genericMTCVerifier(session.config, trust)
	prior, err := verifier.StandaloneCSR(ctx, primary, csr)
	if err != nil || prior.Leaf == nil {
		return errGenericOrder
	}
	response := genericMTCRelativeOutput{
		OperationID:   operationID,
		Status:        "standalone-only",
		StandalonePEM: string(prior.StandalonePEM),
	}
	if primary.AlternateError != nil {
		response.Status = "invalid-alternative"
		return json.NewEncoder(output).Encode(response)
	}
	if len(primary.AlternateURLs) == 0 {
		return json.NewEncoder(output).Encode(response)
	}
	if len(primary.AlternateURLs) > 16 {
		response.Status = "invalid-alternative"
		return json.NewEncoder(output).Encode(response)
	}
	var verified mtcverify.Issuance
	var validCount int
	var pending bool
	var invalid bool
	var retryAfter time.Duration
	for _, alternateURL := range primary.AlternateURLs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if alternateURL == state.Valid.CertificateURL ||
			!acmeflow.ValidApprovedResourceURL(session.config.DirectoryURL,
				session.config.AllowedOrigins, alternateURL) {
			response.Status = "invalid-alternative"
			return json.NewEncoder(output).Encode(response)
		}
		bundle, readErr := session.client.FetchMTCBundleContext(ctx,
			alternateURL, session.config.MTCMaxBundleBytes)
		if readErr != nil {
			if errors.Is(readErr, context.Canceled) ||
				errors.Is(readErr, context.DeadlineExceeded) {
				return readErr
			}
			var httpErr *ca.MTCReadHTTPError
			var uncertain *ca.ACMEMutationOutcomeUncertainError
			if errors.As(readErr, &uncertain) ||
				(errors.As(readErr, &httpErr) && httpErr.Temporary) {
				pending = true
				if httpErr != nil && httpErr.RetryAfter > retryAfter {
					retryAfter = httpErr.RetryAfter
				}
			} else {
				invalid = true
			}
			continue
		}
		if bundle.Pending {
			pending = true
			if bundle.RetryAfter > retryAfter {
				retryAfter = bundle.RetryAfter
			}
			continue
		}
		if len(bundle.AlternateURLs) != 0 || bundle.AlternateError != nil {
			invalid = true
			continue
		}
		candidate, verifyErr := verifier.RelativeCSR(ctx, prior, bundle, csr)
		if verifyErr != nil {
			if errors.Is(verifyErr, context.Canceled) ||
				errors.Is(verifyErr, context.DeadlineExceeded) {
				return verifyErr
			}
			if errors.Is(verifyErr, mtcverify.ErrVerify) {
				invalid = true
			} else {
				pending = true
			}
			continue
		}
		validCount++
		verified = candidate
	}
	switch {
	case validCount > 1:
		response.Status = "ambiguous-alternatives"
	case validCount == 1:
		response.Status = "relative-verified"
		response.RelativePEM = string(verified.RelativePEM)
		response.LandmarkID = base64.RawURLEncoding.EncodeToString(verified.LandmarkID)
		response.LandmarkNumber = verified.LandmarkNumber
		response.LandmarkExpiresAt = verified.LandmarkExpires.UTC().Format(time.RFC3339)
	case pending:
		response.Status = "pending"
		response.RetryAfterSeconds = int64(retryAfter / time.Second)
	case invalid:
		response.Status = "invalid-alternative"
	default:
		response.Status = "unavailable"
	}
	return json.NewEncoder(output).Encode(response)
}
