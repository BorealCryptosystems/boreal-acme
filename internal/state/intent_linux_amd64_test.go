// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func TestInstallIntentReplayAndUpgrade(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	primary, err := store.PutArtifact("standalone", []byte("certificate"))
	if err != nil {
		t.Fatal(err)
	}
	receipt := testReceipt(subject, primary, 7)
	receipt.AlternateURLs = []string{"https://ca.example/acme/mtc/alternate/1"}
	pending := PendingOrder{
		FormatVersion: FormatVersion, Operation: "issue", DirectoryURL: receipt.DirectoryURL,
		AccountURL: receipt.AccountURL, OrderURL: receipt.OrderURL,
		SubjectArtifact: subject, CSRArtifact: testCSRArtifact(t, store),
		CreatedAt: time.Unix(1_800_000_000, 0).UTC().Format(time.RFC3339),
	}
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	intent := InstallIntent{FormatVersion: FormatVersion,
		Standalone: &StandaloneIntent{
			OperationID: "AAAAAAAAAAAAAAAAAAAAAA", OrderURL: receipt.OrderURL,
			CertificateURL:  receipt.CertificateURL,
			AlternateURLs:   receipt.AlternateURLs,
			SubjectArtifact: subject, PrimaryArtifact: primary,
			PolicyDigest: receipt.PolicyDigest, Serial: receipt.Serial,
			TBSDigest: receipt.TBSDigest,
		},
	}
	if err := store.SaveIntent(intent); err != nil {
		t.Fatal(err)
	}
	other := intent
	copy := *intent.Standalone
	copy.OperationID = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
	other.Standalone = &copy
	if err := store.SaveIntent(other); !errors.Is(err, ErrRollback) {
		t.Fatalf("replaced outstanding install: %v", err)
	}
	if err := store.SaveActive(receipt); err != nil {
		t.Fatal(err)
	}
	if loaded, exists, err := store.LoadIntent(); err != nil || !exists ||
		loaded.Standalone.OperationID != intent.Standalone.OperationID {
		t.Fatalf("committed intent not recoverable: %v", err)
	}
	if err := store.ClearIntent(intent.Standalone.OperationID); err != nil {
		t.Fatal(err)
	}
	if err := store.ClearPending(pending.OrderURL); err != nil {
		t.Fatal(err)
	}
	relative, err := store.PutArtifact("relative", []byte("relative certificate"))
	if err != nil {
		t.Fatal(err)
	}
	upgrade := InstallIntent{FormatVersion: FormatVersion,
		Relative: &RelativeIntent{
			OperationID:        base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 16)),
			RelativeArtifact:   relative,
			ExpectedGeneration: receipt.ServerGeneration,
			Serial:             receipt.Serial, TBSDigest: receipt.TBSDigest,
			LandmarkID: "pinned-landmark",
		},
	}
	if err := store.SaveIntent(upgrade); err != nil {
		t.Fatal(err)
	}
	attached := receipt
	attached.Stage = Relative
	attached.RelativeArtifact = relative
	attached.LandmarkID = "pinned-landmark"
	attached.ServerGeneration = testDigest(4)
	if err := store.SaveActive(attached); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := store.LoadIntent(); err != nil || !exists {
		t.Fatalf("committed relative intent not recoverable: %v", err)
	}
	if err := store.ClearIntent(upgrade.Relative.OperationID); err != nil {
		t.Fatal(err)
	}
}

func TestInstallIntentRefusesMissingArtifactAndMixedVariants(t *testing.T) {
	store := testStore(t)
	bad := InstallIntent{FormatVersion: FormatVersion,
		Standalone: &StandaloneIntent{OperationID: "AAAAAAAAAAAAAAAAAAAAAA"},
		Relative:   &RelativeIntent{OperationID: "BBBBBBBBBBBBBBBBBBBBBB"},
	}
	if err := store.SaveIntent(bad); err == nil {
		t.Fatal("accepted mixed intent")
	}
	bad.Relative = nil
	if err := store.SaveIntent(bad); err == nil {
		t.Fatal("accepted incomplete intent")
	}
}
