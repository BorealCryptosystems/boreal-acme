// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mtcverify

import (
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

func TestCurrentRevocationFreshRequiresExplicitPolicy(t *testing.T) {
	for _, test := range []struct {
		name string
		mode certificate.RevocationMode
		crl  []byte
		want bool
	}{
		{"not required without CRL", certificate.RevocationByPolicyNotRequired, nil, true},
		{"not required with CRL", certificate.RevocationByPolicyNotRequired, []byte{1}, false},
		{"required without CRL", certificate.RevocationCRLRequired, nil, false},
		{"unspecified without CRL", certificate.RevocationUnspecified, nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			trust := certificate.Trust{Revocation: test.mode, CRLDER: test.crl}
			if got := currentRevocationFresh(trust); got != test.want {
				t.Fatalf("currentRevocationFresh() = %v, want %v", got, test.want)
			}
		})
	}
}
