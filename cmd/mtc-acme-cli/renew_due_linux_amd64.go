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

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

type renewalDecision struct {
	NextCheck time.Time `json:"nextCheck,omitzero"`
	Source    string    `json:"source"`
	RenewAt   time.Time `json:"renewAt"`
	Renewed   bool      `json:"renewed"`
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

// RFC 9773 sections 4.3.2 and 4.3.3. ARI polling and certificate
// renewal are independent deadlines. An outage cannot postpone an earlier
// renewal selected from the last successful response.
func scheduleRenewal(active state.Receipt, leaf *x509.Certificate, info *ca.ACMERenewalInfo,
	prior state.RenewalSchedule, now time.Time) state.RenewalSchedule {
	if info != nil && info.RetryAfter <= 0 {
		info = nil
	}
	decision := chooseRenewal(leaf, info)
	delay := 6 * time.Hour
	if decision.Source == "ari" {
		delay = min(24*time.Hour, max(time.Minute, info.RetryAfter))
	} else if prior.Source == "ari" && prior.RenewAt.Before(decision.RenewAt) {
		decision.RenewAt = prior.RenewAt
		decision.Source = "ari"
	}
	return state.RenewalSchedule{
		FormatVersion: state.FormatVersion, PrimaryArtifact: active.PrimaryArtifact,
		PolicyDigest: active.PolicyDigest, Source: decision.Source,
		CheckedAt: now.UTC(), NextCheck: now.Add(delay).UTC(),
		RenewAt: decision.RenewAt, NotAfter: leaf.NotAfter.UTC(),
	}
}

func (w *workflow) renewalSchedule(ctx context.Context) (state.RenewalSchedule, error) {
	active, ok, err := w.state.LoadActive()
	if err != nil || !ok || active.DirectoryURL != w.config.DirectoryURL {
		return state.RenewalSchedule{}, errWorkflow
	}
	prior, found, err := w.state.LoadRenewalSchedule(active)
	if err != nil {
		return state.RenewalSchedule{}, err
	}
	now := time.Now().UTC()
	if found {
		if now.Before(prior.CheckedAt) || !now.Before(prior.NotAfter) {
			return state.RenewalSchedule{}, errWorkflow
		}
		if now.Before(prior.NextCheck) || !now.Before(prior.RenewAt) {
			return prior, nil
		}
	}
	leaf, err := w.verifiedRenewalLeaf(ctx)
	if err != nil {
		return state.RenewalSchedule{}, err
	}
	info, err := w.acme.GetRenewalInfo(ctx, leaf)
	if ctx.Err() != nil {
		return state.RenewalSchedule{}, ctx.Err()
	}
	if err != nil {
		info = nil
	}
	schedule := scheduleRenewal(active, leaf, info, prior, time.Now().UTC())
	if err := w.state.SaveRenewalSchedule(active, schedule); err != nil {
		return state.RenewalSchedule{}, err
	}
	return schedule, nil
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
		schedule, err := w.renewalSchedule(ctx)
		if err != nil {
			return err
		}
		decision = renewalDecision{Source: schedule.Source, RenewAt: schedule.RenewAt, NextCheck: schedule.NextCheck}
		if time.Now().Before(decision.RenewAt) {
			return json.NewEncoder(output).Encode(decision)
		}
	}
	if _, err := w.issue(ctx, "renew", false); err != nil {
		return err
	}
	decision.Renewed = true
	decision.NextCheck = time.Time{}
	return json.NewEncoder(output).Encode(decision)
}
