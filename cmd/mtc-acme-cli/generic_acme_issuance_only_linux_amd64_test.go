//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestIssuanceOnlyConfigIsExplicitAndSeparate(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "config.json")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	base := `{"directoryURL":"https://acme-staging-v02.api.letsencrypt.org/directory",` +
		`"stateDirectory":"` + filepath.Join(root, "state") + `",` +
		`"timeout":"30s","mtcIssuanceOnly":true,"mtcMaxBundleBytes":1048576}`
	write(base)
	config, _, err := loadACMEProfileConfig(path, true)
	if err != nil || !config.mtcProfile || !config.MTCIssuanceOnly {
		t.Fatalf("issuance-only config rejected: %v", err)
	}
	if config.MTCMaxCosignatures != 64 {
		t.Fatalf("unexpected default cosignature limit: %d", config.MTCMaxCosignatures)
	}
	if _, _, err := loadACMEProfileConfig(path, false); err == nil {
		t.Fatal("issuance-only config accepted for classic ACME")
	}
	prefix := base[:len(base)-1] + `,"mtcMaxCosignatures":`
	for _, invalid := range []string{"0", "-1", "1025", "null", "1.5", `"4"`, `4,"mtcMaxCosignatures":5`} {
		write(prefix + invalid + "}")
		if _, _, err := loadACMEProfileConfig(path, true); err == nil {
			t.Fatalf("accepted invalid cosignature limit %s", invalid)
		}
	}
	for _, limit := range []int{1, 4, 1024} {
		write(prefix + strconv.Itoa(limit) + "}")
		cfg, _, err := loadACMEProfileConfig(path, true)
		if err != nil || cfg.MTCMaxCosignatures != limit {
			t.Fatalf("cosignature limit %d not applied: %v", limit, err)
		}
	}
	verified := `{"directoryURL":"https://ca.example/directory","stateDirectory":"/state",` +
		`"timeout":"30s","mtcTrustProfile":"generic-policy-v1","mtcTrustConfig":"/policy",` +
		`"mtcTrustAnchor":"/anchor","mtcTrustIdentity":"pinned","mtcMaxPolicyBytes":1048576,` +
		`"mtcMaxBundleBytes":1048576}`
	write(verified)
	if _, _, err := loadACMEProfileConfig(path, true); err != nil {
		t.Fatalf("verified configuration rejected: %v", err)
	}
	write(verified[:len(verified)-1] + `,"mtcMaxCosignatures":64}`)
	if _, _, err := loadACMEProfileConfig(path, true); err == nil {
		t.Fatal("verified configuration accepted an issuance-only limit")
	}
	write(base[:len(base)-1] + `,"mtcTrustIdentity":"untrusted"}`)
	if _, _, err := loadACMEProfileConfig(path, true); err == nil {
		t.Fatal("issuance-only config accepted trust policy fields")
	}
}

func TestIssuanceOnlyIssueWithoutProfile(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "config.json")
	body := `{"directoryURL":"https://ca.example/directory","stateDirectory":"` + state +
		`","timeout":"30s","mtcIssuanceOnly":true,"mtcMaxBundleBytes":1048576}`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}

	// The empty store stops session setup before any network request.
	args := []string{"issue", "--config=" + path, "--csr=" + filepath.Join(root, "request.pem")}
	err := runProfileACMEOrder(t.Context(), args, io.Discard, true)
	if !errors.Is(err, errGenericOrder) {
		t.Fatalf("issue without a profile did not reach session setup: %v", err)
	}
	err = runProfileACMEOrder(t.Context(), append(args, "--cert-profile="), io.Discard, true)
	if !errors.Is(err, errGenericACMEConfig) {
		t.Fatalf("explicitly empty profile should fail configuration validation: %v", err)
	}
}

func TestIssuanceOnlyCosignatureLimits(t *testing.T) {
	d := newDistribution(t)
	csr, _, err := generateClassicP256CSR([]string{"example.test"})
	requireSuccess(t, err)
	for _, count := range []int{3, 4, 64} {
		bundle := d.issueWithCosigners(t, csr, d.now.Add(time.Hour), count)
		err := inspectUnverifiedStandalone(bundle.PEM, csr, defaultIssuanceOnlyCosignatures)
		if err != nil {
			t.Errorf("rejected standalone proof with %d cosignatures: %v", count, err)
		}
		err = inspectUnverifiedStandalone(bundle.PEM, csr, count-1)
		if !errors.Is(err, errGenericOrder) {
			t.Errorf("accepted %d cosignatures above configured limit", count)
		}
	}
	large := d.issueWithCosigners(t, csr, d.now.Add(time.Hour), 65)
	err = inspectUnverifiedStandalone(large.PEM, csr, defaultIssuanceOnlyCosignatures)
	if !errors.Is(err, errGenericOrder) {
		t.Fatal("accepted 65 cosignatures with the default limit")
	}
	requireSuccess(t, inspectUnverifiedStandalone(large.PEM, csr, 65))
	other, _, err := generateClassicP256CSR([]string{"example.test"})
	requireSuccess(t, err)
	if err := inspectUnverifiedStandalone(large.PEM, other, 65); !errors.Is(err, errGenericOrder) {
		t.Fatal("accepted a different CSR key")
	}
	oversized := d.issueWithCosigners(t, csr, d.now.Add(time.Hour), 110)
	if err := inspectUnverifiedStandalone(oversized.PEM, csr, 110); !errors.Is(err, errGenericOrder) {
		t.Fatal("accepted a leaf larger than 256 KiB")
	}
}

func TestIssuanceOnlyRejectsMalformedRepresentation(t *testing.T) {
	csr, _, err := generateClassicP256CSR([]string{"example.org"})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{
		nil,
		[]byte("-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n"),
		[]byte("-----BEGIN UNKNOWN-----\nAA==\n-----END UNKNOWN-----\n"),
	} {
		err := inspectUnverifiedStandalone(input, csr, defaultIssuanceOnlyCosignatures)
		if !errors.Is(err, errGenericOrder) {
			t.Fatalf("malformed representation accepted: %v", err)
		}
	}
}
