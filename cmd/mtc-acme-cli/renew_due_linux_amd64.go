// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
)

type renewalDecision struct {
	Source  string    `json:"source"`
	RenewAt time.Time `json:"renewAt"`
	Renewed bool      `json:"renewed"`
}

// Spread renewals within the suggested window. Deriving the offset from
// the verified DER keeps it stable across restarts and timer invocations.
func chooseRenewal(leaf *x509.Certificate, info *ca.ACMERenewalInfo) renewalDecision {
	if info != nil {
		start, end := info.SuggestedWindow.Start, info.SuggestedWindow.End
		if !start.IsZero() && end.After(start) && !end.After(leaf.NotAfter) && end.After(leaf.NotBefore) {
			if start.Before(leaf.NotBefore) {
				start = leaf.NotBefore
			}
			digest := sha256.Sum256(leaf.Raw)
			offset := time.Duration(binary.BigEndian.Uint64(digest[:8]) % uint64(end.Sub(start)))
			return renewalDecision{Source: "ari", RenewAt: start.Add(offset).UTC()}
		}
	}
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	return renewalDecision{Source: "local", RenewAt: leaf.NotAfter.Add(-lifetime / 3).UTC()}
}

// The workflow lock covers the decision and the standard renewal path.
// A failed validation must never be confused with unavailable ARI advice.
func (w *workflow) renewDue(ctx context.Context, output io.Writer) error {
	pending, found, err := w.state.LoadPending()
	if err != nil {
		return err
	}
	var decision renewalDecision
	if found {
		if pending.Operation != "renew" {
			return errWorkflow
		}
		decision.Source = "resume"
		decision.RenewAt = time.Now().UTC()
	} else {
		leaf, err := w.verifiedRenewalLeaf(ctx)
		if err != nil {
			return err
		}
		info, err := w.acme.GetRenewalInfo(ctx, leaf)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			info = nil
		}
		decision = chooseRenewal(leaf, info)
		if time.Now().Before(decision.RenewAt) {
			return json.NewEncoder(output).Encode(decision)
		}
	}
	if _, err := w.issue(ctx, "renew", false); err != nil {
		return err
	}
	decision.Renewed = true
	return json.NewEncoder(output).Encode(decision)
}
