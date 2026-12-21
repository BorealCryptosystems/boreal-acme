//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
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
	if _, _, err := loadACMEProfileConfig(path, false); err == nil {
		t.Fatal("issuance-only config accepted for classic ACME")
	}
	write(base[:len(base)-1] + `,"mtcTrustIdentity":"untrusted"}`)
	if _, _, err := loadACMEProfileConfig(path, true); err == nil {
		t.Fatal("issuance-only config accepted trust policy fields")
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
		if err := inspectUnverifiedStandalone(input, csr); !errors.Is(err, errGenericOrder) {
			t.Fatalf("malformed representation accepted: %v", err)
		}
	}
}
