// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
)

func TestGenericHTTPChallengeAcceptsSharedPathAndPreservesProofMode(t *testing.T) {
	webroot := t.TempDir()
	wellKnown := filepath.Join(webroot, ".well-known")
	challengeDir := filepath.Join(wellKnown, "acme-challenge")
	if err := os.Mkdir(wellKnown, 0777); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(challengeDir, 0777); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{webroot, wellKnown, challengeDir} {
		if err := os.Chmod(path, 0777); err != nil {
			t.Fatal(err)
		}
	}
	identity := genericstate.ChallengeIdentity{
		Token:   "example-token",
		Proof:   "example-token.example-thumbprint",
		Webroot: webroot,
	}
	proofPath := filepath.Join(challengeDir, identity.Token)
	if err := os.WriteFile(proofPath, []byte(identity.Proof), 0666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(proofPath, 0666); err != nil {
		t.Fatal(err)
	}
	publication, err := publishGenericHTTPChallenge(identity, true)
	if err != nil {
		t.Fatalf("shared path with exact proof refused: %v", err)
	}
	stat, err := os.Stat(proofPath)
	if err != nil || stat.Mode().Perm() != 0666 {
		t.Fatalf("existing proof mode changed: %v, %v", stat, err)
	}
	if err := ensureGenericHTTPChallenge(identity, publication); err != nil {
		t.Fatalf("unchanged proof refused: %v", err)
	}
	if err := os.WriteFile(proofPath, []byte("X"+identity.Proof[1:]), 0666); err != nil {
		t.Fatal(err)
	}
	if err := ensureGenericHTTPChallenge(identity, publication); err == nil {
		t.Fatal("modified proof accepted")
	}
	if err := removeGenericHTTPChallenge(identity, publication); err == nil {
		t.Fatal("modified proof removed")
	}
	// Keep the previous inode allocated so the filesystem cannot recycle
	// its number before we exercise the replacement check.
	if err := os.Rename(proofPath, proofPath+".previous"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proofPath, []byte(identity.Proof), 0666); err != nil {
		t.Fatal(err)
	}
	if err := ensureGenericHTTPChallenge(identity, publication); err == nil {
		t.Fatal("replacement inode accepted")
	}
}

func TestGenericHTTPChallengeRefusesSymlinkedProof(t *testing.T) {
	webroot := t.TempDir()
	challengeDir := filepath.Join(webroot, ".well-known", "acme-challenge")
	if err := os.MkdirAll(challengeDir, 0755); err != nil {
		t.Fatal(err)
	}
	identity := genericstate.ChallengeIdentity{
		Token:   "example-token",
		Proof:   "example-token.example-thumbprint",
		Webroot: webroot,
	}
	outside := filepath.Join(webroot, "outside")
	if err := os.WriteFile(outside, []byte(identity.Proof), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(challengeDir, identity.Token)); err != nil {
		t.Fatal(err)
	}
	if _, err := publishGenericHTTPChallenge(identity, true); err == nil {
		t.Fatal("symlinked proof accepted")
	}
}

func TestGenericHTTPChallengeRefusesSymlinkedDirectory(t *testing.T) {
	webroot := t.TempDir()
	other := t.TempDir()
	if err := os.Mkdir(filepath.Join(other, "acme-challenge"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(webroot, ".well-known")); err != nil {
		t.Fatal(err)
	}
	identity := genericstate.ChallengeIdentity{
		Token:   "example-token",
		Proof:   "example-token.example-thumbprint",
		Webroot: webroot,
	}
	if _, err := publishGenericHTTPChallenge(identity, false); err == nil {
		t.Fatal("symlinked challenge directory accepted")
	}
}
