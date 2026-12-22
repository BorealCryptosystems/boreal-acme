// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package acmeclient

import (
	"bytes"
	"testing"

	"github.com/BorealCryptosystems/boreal-acme/internal/acme"
	acmeAPI "github.com/BorealCryptosystems/boreal-acme/internal/acme/api"
	"github.com/BorealCryptosystems/boreal-acme/internal/jose"
)

func TestGenericOrderProfilePayload(t *testing.T) {
	identifiers := []acme.Identifier{{Type: acme.DNS, Value: "subscriber.example.test"}}
	withProfile, err := newGenericOrderPayload(identifiers, "", "mtcshortlived")
	if err != nil || !bytes.Contains(withProfile, []byte(`"profile":"mtcshortlived"`)) {
		t.Fatalf("explicit profile absent from newOrder: %s, %v", withProfile, err)
	}
	withoutProfile, err := newGenericOrderPayload(identifiers, "", "")
	if err != nil || bytes.Contains(withoutProfile, []byte(`"profile"`)) {
		t.Fatalf("default order gained profile: %s, %v", withoutProfile, err)
	}
	for _, invalid := range []string{"", "MTC", "classic\n", "a/b", string(bytes.Repeat([]byte{'a'}, 65))} {
		if acme.ValidCertificateProfile(invalid) {
			t.Fatalf("invalid profile accepted: %q", invalid)
		}
	}
	if !acme.ValidCertificateProfile("mtcshortlived") {
		t.Fatal("staging profile rejected")
	}
}

func TestGenericOrderRejectsUnadvertisedProfile(t *testing.T) {
	client := &ACMEClient{
		dirLoc: "https://ca.example/directory",
		dir:    &acmeAPI.Directory{NewOrder: "https://ca.example/new-order"},
		acc:    &acme.Account{Status: acme.StatusValid},
		kid:    "https://ca.example/account/1",
		Key:    &jose.JSONWebKey{},
	}
	identifiers := []acme.Identifier{{Type: acme.DNS, Value: "subscriber.example.test"}}
	for _, meta := range []*acmeAPI.Meta{
		nil,
		{},
		{Profiles: map[string]string{"other": "Another profile"}},
	} {
		client.dir.Meta = meta
		order, err := client.NewGenericOrderWithProfileContext(t.Context(), identifiers, "", "mtcshortlived")
		if order != nil || err == nil || err.Error() != "ACME certificate profile is not advertised" {
			t.Fatalf("unexpected result for unadvertised profile with meta %+v: %v, %v", meta, order, err)
		}
	}
}
