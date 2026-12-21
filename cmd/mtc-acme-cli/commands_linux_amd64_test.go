// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

func TestWatcherDoesNotEmitStandaloneOnPending202(t *testing.T) {
	if watchShouldEmit(state.Receipt{Stage: state.Standalone}, 30*time.Second) ||
		watchShouldEmit(state.Receipt{Stage: state.Standalone}, 0) ||
		watchShouldEmit(state.Receipt{Stage: state.Relative}, 30*time.Second) ||
		!watchShouldEmit(state.Receipt{Stage: state.Relative}, 0) {
		t.Fatal("watcher confused pending standalone with attached relative")
	}
}

func TestRelativeOutputHasTypedPendingAndAttachedStates(t *testing.T) {
	for _, tc := range []struct {
		receipt state.Receipt
		retry   time.Duration
		want    string
		ok      bool
	}{
		{receipt: state.Receipt{Stage: state.Standalone}, retry: 30 * time.Second,
			want: "pending", ok: true},
		{receipt: state.Receipt{Stage: state.Relative}, want: "attached", ok: true},
		{receipt: state.Receipt{Stage: state.Standalone}},
		{receipt: state.Receipt{Stage: state.Relative}, retry: time.Second},
	} {
		got, ok := relativeOutputStatus(tc.receipt, tc.retry)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("relative status %q/%t, want %q/%t", got, ok, tc.want, tc.ok)
		}
	}
}

func TestWriteRenewalInfo(t *testing.T) {
	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	info := &ca.ACMERenewalInfo{RetryAfter: 6 * time.Hour}
	info.SuggestedWindow.Start = start
	info.SuggestedWindow.End = start.Add(24 * time.Hour)
	var output bytes.Buffer
	if err := writeRenewalInfo(&output, info); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		SuggestedWindow struct {
			Start time.Time `json:"start"`
			End   time.Time `json:"end"`
		} `json:"suggestedWindow"`
		RetryAfter string `json:"retryAfter"`
	}
	if err := json.Unmarshal(output.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.SuggestedWindow.Start.Equal(start) ||
		!decoded.SuggestedWindow.End.Equal(info.SuggestedWindow.End) ||
		decoded.RetryAfter != "6h0m0s" {
		t.Fatalf("renewal-info output = %s", output.Bytes())
	}
	if err := writeRenewalInfo(&output, nil); err == nil {
		t.Fatal("missing renewal information was encoded")
	}
}
