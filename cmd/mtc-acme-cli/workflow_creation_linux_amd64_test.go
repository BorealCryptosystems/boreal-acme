// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"

	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

func TestWorkflowRefusesSecondOrderAfterUnknownCreation(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := store.PutArtifact("subject", []byte("subject key"))
	if err != nil {
		t.Fatal(err)
	}
	csr, err := store.PutArtifact("csr", []byte("signed csr"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCreation(state.CreationIntent{
		FormatVersion:   state.FormatVersion,
		Operation:       "issue",
		DirectoryURL:    "https://ca.example/directory",
		AccountURL:      "https://ca.example/account/1",
		SubjectArtifact: subject,
		CSRArtifact:     csr,
		CSRDigest:       strings.TrimPrefix(csr, "csr-"),
		RequestDigest:   strings.Repeat("b", 64),
		CreatedAt:       time.Unix(1_800_000_000, 0).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	knownURL := "https://ca.example/orders/%7Eone?cursor=2"
	if err := store.SaveKnownCreationOrderURL(knownURL); err != nil {
		t.Fatal(err)
	}
	if status, err := localMTCOrderStatus(store); err != nil ||
		status.Phase != "creation-uncertain" || status.OrderURL != knownURL ||
		status.AccountURL != "https://ca.example/account/1" {
		t.Fatalf("known uncertain order not inspectable: %#v %v", status, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = state.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	flow := &workflow{state: store}
	if _, err := flow.issue(context.Background(), "issue", false); !errors.Is(err, acmeflow.ErrOrderCreationUncertain) {
		t.Fatalf("second newOrder was not blocked: %v", err)
	}
}

func TestOptionalAlternateLinksNeverSelectFirstImplicitly(t *testing.T) {
	links := []string{"https://ca.example/alternate/1", "https://ca.example/alternate/2"}
	got := usableAlternateURLs(ca.MTCBundle{AlternateURLs: links})
	if len(got) != 2 || got[0] != links[0] || got[1] != links[1] {
		t.Fatalf("alternate links were lost: %v", got)
	}
	got[0] = "changed"
	if links[0] == "changed" {
		t.Fatal("untrusted bundle aliases durable state")
	}
	if got := usableAlternateURLs(ca.MTCBundle{
		AlternateURLs:  links,
		AlternateError: errors.New("invalid optional link"),
	}); len(got) != 0 {
		t.Fatalf("malformed optional link used: %v", got)
	}
}

func TestRelativeCandidateSelectionIsTypedAndUnambiguous(t *testing.T) {
	for _, tc := range []struct {
		valid, invalid, unavailable int
		pending                     bool
		want                        error
	}{
		{valid: 1},
		{valid: 1, pending: true, invalid: 1},
		{valid: 2, want: errRelativeAmbiguous},
		{pending: true},
		{invalid: 1, want: errRelativeInvalid},
		{unavailable: 1, want: errRelativeUnavailable},
		{want: errWorkflow},
	} {
		got := classifyRelativeCandidates(tc.valid, tc.pending,
			tc.invalid, tc.unavailable)
		if !errors.Is(got, tc.want) {
			t.Fatalf("selection (%d,%t,%d,%d) = %v; want %v",
				tc.valid, tc.pending, tc.invalid, tc.unavailable, got, tc.want)
		}
	}
}
