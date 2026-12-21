// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestExplicitCertificateProfileRequiresIssuance(t *testing.T) {
	accepted, err := parseGenericOrderArgs([]string{
		"issue", "--config=/tmp/mtc.json", "--csr=/tmp/request.pem",
		"--cert-profile=mtcshortlived",
	})
	if err != nil || accepted.certProfile != "mtcshortlived" {
		t.Fatalf("explicit profile = %q, %v", accepted.certProfile, err)
	}

	for _, args := range [][]string{
		{"issue", "--config=/tmp/mtc.json", "--csr=/tmp/request.pem", "--cert-profile="},
		{"issue", "--config=/tmp/mtc.json", "--csr=/tmp/request.pem", "--cert-profile=mtcshortlived", "--cert-profile=classic"},
		{"resume", "--config=/tmp/mtc.json", "--operation-id=id", "--cert-profile=mtcshortlived"},
		{"order", "list", "--config=/tmp/mtc.json", "--cert-profile=mtcshortlived"},
	} {
		if _, err := parseGenericOrderArgs(args); err == nil {
			t.Fatalf("accepted invalid certificate profile arguments: %v", args)
		}
	}
}
