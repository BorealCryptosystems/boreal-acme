//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/dnsidentity"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

// A CA may advance the order to ready or valid while the CLI is offline.
// Reconcile the exact authorization before finalization or installation so
// an old activation marker cannot be bypassed by an order status change.
func (w *workflow) reconcileChallengeActivation(ctx context.Context,
	orderURL string,
) error {
	if w == nil || w.state == nil || w.acme == nil || ctx == nil ||
		ctx.Err() != nil {
		return errWorkflow
	}
	intent, exists, err := w.state.LoadChallengeActivation()
	if err != nil || !exists {
		return err
	}
	if intent.DirectoryURL != w.config.DirectoryURL ||
		intent.AccountURL != w.acme.AccountURL() ||
		intent.OrderURL != orderURL ||
		!acmeflow.ValidApprovedResourceURL(w.config.DirectoryURL,
			w.config.AllowedOrigins, intent.AuthorizationURL) ||
		!acmeflow.ValidApprovedResourceURL(w.config.DirectoryURL,
			w.config.AllowedOrigins, intent.ChallengeURL) {
		return errWorkflow
	}
	authz, err := w.acme.GetGenericAuthorizationContext(ctx,
		intent.AuthorizationURL)
	if err != nil || authz == nil || authz.Identifier.Type != acme.DNS ||
		!dnsidentity.EqualResponseName(authz.Identifier.Value, w.config.Domain) ||
		authz.Wildcard ||
		!authz.ExpiresAt.IsZero() && !authz.ExpiresAt.After(time.Now()) {
		return errWorkflow
	}
	return w.challengeActivationStatus(orderURL, intent.AuthorizationURL,
		authz.Status)
}

// challengeActivationStatus reconciles a prior activation by reading the exact
// authorization. Pending is inconclusive: neither a second POST nor a new
// challenge is safe without an explicit operator decision.
func (w *workflow) challengeActivationStatus(orderURL, authzURL string,
	status acme.Status,
) error {
	if w == nil || w.state == nil || w.acme == nil ||
		!acmeflow.ValidApprovedResourceURL(w.config.DirectoryURL,
			w.config.AllowedOrigins, orderURL) ||
		!acmeflow.ValidApprovedResourceURL(w.config.DirectoryURL,
			w.config.AllowedOrigins, authzURL) {
		return errWorkflow
	}
	intent, exists, err := w.state.LoadChallengeActivation()
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if intent.DirectoryURL != w.config.DirectoryURL ||
		intent.AccountURL != w.acme.AccountURL() ||
		intent.OrderURL != orderURL || intent.AuthorizationURL != authzURL ||
		!acmeflow.ValidApprovedResourceURL(w.config.DirectoryURL,
			w.config.AllowedOrigins, intent.ChallengeURL) {
		return errWorkflow
	}
	if status == acme.StatusValid {
		return w.state.ClearChallengeActivation(intent)
	}
	if status == acme.StatusPending {
		return acmeflow.ErrChallengeActivationUncertain
	}
	return errWorkflow
}

func (w *workflow) beforeChallengeActivation(orderURL, authzURL,
	challengeURL, token string,
) error {
	if w == nil || w.state == nil || w.acme == nil ||
		!acmeflow.ValidApprovedResourceURL(w.config.DirectoryURL,
			w.config.AllowedOrigins, orderURL) ||
		!acmeflow.ValidApprovedResourceURL(w.config.DirectoryURL,
			w.config.AllowedOrigins, authzURL) ||
		!acmeflow.ValidApprovedResourceURL(w.config.DirectoryURL,
			w.config.AllowedOrigins, challengeURL) {
		return errWorkflow
	}
	return w.state.SaveChallengeActivation(state.ChallengeActivation{
		FormatVersion:    state.FormatVersion,
		DirectoryURL:     w.config.DirectoryURL,
		AccountURL:       w.acme.AccountURL(),
		OrderURL:         orderURL,
		AuthorizationURL: authzURL,
		ChallengeURL:     challengeURL,
		Token:            token,
		CreatedAt:        time.Now().UTC().Format(time.RFC3339),
	})
}
