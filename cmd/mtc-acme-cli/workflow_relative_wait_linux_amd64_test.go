// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

func TestRelativeOperatorWaitBlocksFetchAfterRestart(t *testing.T) {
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
	primary, err := store.PutArtifact("standalone", []byte("certificate"))
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	active := state.Receipt{
		FormatVersion: state.FormatVersion, Stage: state.Standalone,
		LogNumber: 3, Index: 7, Serial: strconv.FormatUint(3<<48|7, 10),
		TBSDigest: digest, PolicyDigest: digest,
		DirectoryURL:    "https://ca.example/directory",
		AccountURL:      "https://ca.example/account/1",
		OrderURL:        "https://ca.example/order/1",
		CertificateURL:  "https://ca.example/certificate/1",
		AlternateURLs:   []string{"https://ca.example/relative/1"},
		SubjectArtifact: subject, PrimaryArtifact: primary,
		ServerGeneration: digest,
		UpdatedAt:        time.Now().UTC().Format(time.RFC3339),
	}
	if err := store.SaveActive(active); err != nil {
		t.Fatal(err)
	}
	date := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second).Add(time.Second).Format(time.RFC3339)
	if err := store.SaveRelativeWait(state.RelativeWait{
		FormatVersion: state.FormatVersion, OrderURL: active.OrderURL,
		ServerGeneration: active.ServerGeneration, NotBefore: date,
		RequiresOperator: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = state.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := &workflow{state: store}
	_, retry, err := w.syncRelative(context.Background())
	if !errors.Is(err, errRetryAfterLimit) || retry < time.Hour {
		t.Fatalf("relative GET not blocked after restart: %v, %v", retry, err)
	}
}
