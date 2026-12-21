// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acmeflow

import (
	"context"
	"errors"
	"time"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
)

// FetchStandalone checks the primary representation of a finalized order.
// Optional alternate URLs must remain within configured HTTPS origins.
func (flow Flow) FetchStandalone(ctx context.Context,
	certificateURL string, maxBytes int64,
) (ca.MTCBundle, error) {
	if ctx == nil || flow.ACME == nil ||
		!flow.approvedResource(certificateURL) ||
		maxBytes <= 0 || maxBytes > 1<<20 {
		return ca.MTCBundle{}, ErrOrder
	}
	if _, ok := ctx.Deadline(); !ok {
		return ca.MTCBundle{}, ErrOrder
	}
	if err := ctx.Err(); err != nil {
		return ca.MTCBundle{}, err
	}
	bundle, err := flow.ACME.FetchMTCBundleContext(ctx, certificateURL, maxBytes)
	if err != nil {
		return ca.MTCBundle{}, classifyReadError(err)
	}
	if bundle.Pending {
		return ca.MTCBundle{}, flow.recordPendingCertificate(certificateURL,
			bundle.RetryAfter)
	}
	if len(bundle.PEM) == 0 {
		return ca.MTCBundle{}, ErrOrder
	}
	for _, alternate := range bundle.AlternateURLs {
		if !flow.approvedResource(alternate) {
			bundle.AlternateURLs = nil
			bundle.AlternateError = ErrOrder
			break
		}
	}
	return bundle, nil
}

func (flow Flow) recordPendingCertificate(certificateURL string,
	advertised time.Duration,
) error {
	retry, ok := bundlePollDelay(advertised, flow.PollInterval)
	if !ok || flow.OnCertificatePending == nil {
		return ErrOrder
	}
	if err := flow.OnCertificatePending(certificateURL, retry); err != nil {
		return err
	}
	return ErrCertificatePending
}

// Missing or unusable optional Retry-After uses the configured bounded poll.
func bundlePollDelay(advertised, configured time.Duration) (time.Duration, bool) {
	if advertised > 0 {
		return advertised, true
	}
	if configured <= 0 || configured > time.Minute {
		return 0, false
	}
	return configured, true
}

// FetchRelativeOnce returns either one complete alternate or a bounded
// Retry-After. The caller durably records pending work and schedules a retry.
func (flow Flow) FetchRelativeOnce(ctx context.Context,
	alternateURL string, maxBytes int64,
) (ca.MTCBundle, error) {
	if ctx == nil || flow.ACME == nil ||
		!flow.approvedResource(alternateURL) ||
		maxBytes <= 0 || maxBytes > 1<<20 {
		return ca.MTCBundle{}, ErrOrder
	}
	if err := ctx.Err(); err != nil {
		return ca.MTCBundle{}, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return ca.MTCBundle{}, ErrOrder
	}
	bundle, err := flow.ACME.FetchMTCBundleContext(ctx, alternateURL, maxBytes)
	if err != nil {
		return ca.MTCBundle{}, classifyReadError(err)
	}
	if bundle.Pending {
		if len(bundle.PEM) != 0 || len(bundle.AnchorID) != 0 {
			return ca.MTCBundle{}, ErrOrder
		}
		return bundle, nil
	}
	if len(bundle.PEM) == 0 || len(bundle.AlternateURLs) != 0 ||
		bundle.AlternateError != nil {
		return ca.MTCBundle{}, errors.Join(ErrOrder,
			errors.New("unexpected alternate certificate response"))
	}
	return bundle, nil
}
