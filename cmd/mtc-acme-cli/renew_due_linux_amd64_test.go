// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/x509"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"testing"
	"time"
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
