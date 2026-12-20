// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/BorealCryptosystems/boreal-acme/internal/control"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

func sampleConfig(root string) config {
	return config{
		DirectoryURL: "https://ca.example/acme/mtc/directory",
		Domain:       "www.example.org", CARoot: filepath.Join(root, "root.pem"),
		ControlSocket:  filepath.Join(root, "control.sock"),
		StateDirectory: filepath.Join(root, "state"),
		TrustConfig:    filepath.Join(root, "trust-state"),
		TrustAnchor:    filepath.Join(root, "trust-anchor"),
		TrustIdentity:  "pinned-log", MaxPolicyBytes: 1 << 20,
		MaxCheckpointBytes: 1 << 20, MaxLandmarkBytes: 1 << 20,
		MaxActiveLandmarks: 64, MaxTileRequests: 100,
		MaxEntryBytes: 8 << 20, MaxOrderBytes: 1 << 16,
		MaxBundleBytes: 1 << 20, MaxProofBytes: 1 << 20,
		MaxProofHeaderBytes: 16 << 10, ProofLifetime: "120s",
		DistributionTime: "10s", MaxCheckpointAge: "24h",
		MaxFutureSkew: "1m", ControlTime: "10s",
		ACMETime: "10s", OperationTime: "30m", PollInterval: "2s",
		ChallengeLifetime: "5m", RetryInterval: "30s",
		MaxRetryAfter: "24h",
	}
}

func TestConfigRequiresOwnerOnlyUniqueValidFields(t *testing.T) {
	root := t.TempDir()
	encoded, err := json.Marshal(sampleConfig(root))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "config.json")
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadConfig(path); err != nil {
		t.Fatal(err)
	}
	withTerms := sampleConfig(root)
	withTerms.TermsOfServiceURL = "https://ca.example/terms?version=2#section"
	withTermsJSON, err := json.Marshal(withTerms)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, withTermsJSON, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadConfig(path); err != nil {
		t.Fatalf("exact HTTPS terms URL with fragment rejected: %v", err)
	}
	withOrigin := sampleConfig(root)
	withOrigin.AllowedOrigins = []string{"https://accounts.example:8443"}
	withOriginJSON, err := json.Marshal(withOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, withOriginJSON, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadConfig(path); err != nil {
		t.Fatalf("approved additional account origin rejected: %v", err)
	}
	for _, change := range []func(*config){
		func(value *config) { value.TermsOfServiceURL = "http://ca.example/terms" },
		func(value *config) { value.TermsOfServiceURL = "https://%C3%A9.example/terms" },
		func(value *config) { value.TermsOfServiceURL = "https://ca.example/terms#%0d" },
		func(value *config) { value.EABKeyID = "kid" },
		func(value *config) { value.EABMACKeyFile = "relative-key"; value.EABKeyID = "kid" },
		func(value *config) { value.Contacts = []string{"mailto:"} },
		func(value *config) { value.AllowedOrigins = []string{"https://foreign.example/hidden"} },
	} {
		changed := sampleConfig(root)
		change(&changed)
		candidate, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, candidate, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadConfig(path); !errors.Is(err, errConfig) {
			t.Fatalf("unsafe MTC account configuration accepted: %v", err)
		}
	}
	withClientIdentity := append(bytes.TrimSuffix(encoded, []byte("}")),
		[]byte(`,"clientCertificateFile":"/tmp/client.pem"}`)...)
	if err := os.WriteFile(path, withClientIdentity, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadConfig(path); !errors.Is(err, errConfig) {
		t.Fatalf("MTC client mTLS option accepted: %v", err)
	}
	for _, invalid := range []string{"", "0s", "1s", "forever"} {
		changed := sampleConfig(root)
		changed.MaxRetryAfter = invalid
		candidate, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, candidate, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadConfig(path); !errors.Is(err, errConfig) {
			t.Fatalf("invalid maxRetryAfter accepted: %q, %v", invalid, err)
		}
	}
	duplicate := bytes.Replace(encoded,
		[]byte(`"domain":"www.example.org"`),
		[]byte(`"domain":"www.example.org","domain":"other.example.org"`), 1)
	if bytes.Equal(duplicate, encoded) {
		t.Fatal("fixture did not inject duplicate")
	}
	if err := os.WriteFile(path, duplicate, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadConfig(path); err == nil {
		t.Fatal("accepted duplicate config key")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadConfig(path); err == nil {
		t.Fatal("accepted readable config")
	}
}

func TestAcknowledgedRejectsWrongRepresentation(t *testing.T) {
	valid := control.Response{
		Code: "ok", Stage: "relative", Serial: "123",
		TBSDigest: "tbs", LandmarkID: "landmark",
		Generation: string(bytes.Repeat([]byte{'a'}, 64)),
	}
	if !acknowledged(valid, state.Relative, "123", "tbs", "landmark") {
		t.Fatal("valid relative acknowledgment rejected")
	}
	for _, changed := range []control.Response{
		{Code: "rejected", Stage: valid.Stage, Serial: valid.Serial,
			TBSDigest: valid.TBSDigest, LandmarkID: valid.LandmarkID,
			Generation: valid.Generation},
		{Code: "ok", Stage: "standalone", Serial: valid.Serial,
			TBSDigest: valid.TBSDigest, Generation: valid.Generation},
		{Code: "ok", Stage: valid.Stage, Serial: valid.Serial,
			TBSDigest: valid.TBSDigest, LandmarkID: "other",
			Generation: valid.Generation},
	} {
		if acknowledged(changed, state.Relative, "123", "tbs", "landmark") {
			t.Fatal("accepted mismatched server acknowledgment")
		}
	}
}

func TestRetryCategoryDoesNotEchoUntrustedError(t *testing.T) {
	if got := retryCategory(errors.New("remote says secret-token\nACME")); got != "ACME unavailable or rejected; retrying" {
		t.Fatalf("unsafe diagnostic: %q", got)
	}
	if got := retryCategory(context.DeadlineExceeded); got != "operation deadline exceeded; retrying" {
		t.Fatalf("wrong deadline diagnostic: %q", got)
	}
}
