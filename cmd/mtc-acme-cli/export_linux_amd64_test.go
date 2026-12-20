// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/base64"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

func TestTrustExportChecksDerivedIDsAndExpiry(t *testing.T) {
	caID := []byte{0x84, 0x93, 0x74, 1, 2, 1, 1, 1}
	landmark, err := certificate.LandmarkTrustAnchorID(caID, 42, 7)
	if err != nil {
		t.Fatal(err)
	}
	group, err := certificate.LandmarkGroupID(caID, 42, 7)
	if err != nil {
		t.Fatal(err)
	}
	value := trustExport{
		FormatVersion: 1, Domain: "www.example.org",
		CAID:            base64.RawURLEncoding.EncodeToString(caID),
		LandmarkID:      base64.RawURLEncoding.EncodeToString(landmark),
		LandmarkGroupID: base64.RawURLEncoding.EncodeToString(group),
		LogNumber:       42, LandmarkNumber: 7,
		ExpiresAt:     time.Now().Add(time.Hour).UTC(),
		PolicyVersion: 1,
		PolicyDigest:  string(bytes.Repeat([]byte{'a'}, 64)),
	}
	if !validTrustExport(value, "www.example.org") {
		t.Fatal("valid diagnostic IDs rejected")
	}
	value.LandmarkNumber = 8
	if validTrustExport(value, "www.example.org") {
		t.Fatal("accepted ID/landmark mismatch")
	}
	value.LandmarkNumber = 7
	value.ExpiresAt = time.Now().Add(-time.Second)
	if validTrustExport(value, "www.example.org") {
		t.Fatal("accepted expired landmark")
	}
}
