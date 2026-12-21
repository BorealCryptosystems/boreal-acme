// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/x509"
	"testing"
	"time"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

func TestChooseRenewal(t *testing.T) {
	start := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	cert := &x509.Certificate{Raw: []byte("stable input"), NotBefore: start, NotAfter: start.AddDate(0, 3, 0)}
	fallback := chooseRenewal(cert, nil)
	if fallback.Source != "local" || !fallback.RenewAt.Equal(start.Add(60*24*time.Hour)) {
		t.Fatal("wrong two-thirds fallback")
	}
	info := new(ca.ACMERenewalInfo)
	info.SuggestedWindow.Start = start.Add(58 * 24 * time.Hour)
	info.SuggestedWindow.End = start.Add(68 * 24 * time.Hour)
	result := chooseRenewal(cert, info)
	if result.Source != "ari" || result != chooseRenewal(cert, info) || result.RenewAt.Before(info.SuggestedWindow.Start) || !result.RenewAt.Before(info.SuggestedWindow.End) {
		t.Fatal("unstable or invalid renewal selection")
	}
	for _, end := range []time.Time{info.SuggestedWindow.Start, cert.NotAfter.Add(time.Second), start} {
		info.SuggestedWindow.End = end
		if chooseRenewal(cert, info) != fallback {
			t.Fatal("unsafe window overrode local schedule")
		}
	}
}

func TestARIPollBoundsAndFallback(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	leaf := &x509.Certificate{Raw: []byte("issued"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(72 * time.Hour)}
	info := new(ca.ACMERenewalInfo)
	info.SuggestedWindow.Start = now.Add(time.Hour)
	info.SuggestedWindow.End = now.Add(2 * time.Hour)
	var active state.Receipt
	var prior state.RenewalSchedule
	for _, tc := range []struct{ retry, want time.Duration }{
		{time.Second, time.Minute}, {91 * time.Second, 91 * time.Second}, {25 * time.Hour, 24 * time.Hour},
	} {
		info.RetryAfter = tc.retry
		prior = scheduleRenewal(active, leaf, info, state.RenewalSchedule{}, now)
		if prior.Source != "ari" || prior.NextCheck.Sub(now) != tc.want || prior.RenewAt != chooseRenewal(leaf, info).RenewAt {
			t.Fatalf("unexpected ARI decision for %v", tc.retry)
		}
	}
	info.RetryAfter = 0
	fallback := scheduleRenewal(active, leaf, info, state.RenewalSchedule{}, now)
	if fallback.Source != "local" || fallback.NextCheck.Sub(now) != 6*time.Hour {
		t.Fatal("unusable retry interval")
	}
	outage := scheduleRenewal(active, leaf, nil, prior, now)
	if outage.Source != "ari" || outage.RenewAt != prior.RenewAt || outage.NextCheck != fallback.NextCheck {
		t.Fatal("failed refresh delayed earlier renewal")
	}
}
