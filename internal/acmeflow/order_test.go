// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acmeflow

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/acme"
	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
)

func TestRenewalReplacementFollowsDirectoryAnnouncement(t *testing.T) {
	previous := &x509.Certificate{
		AuthorityKeyId: []byte{1}, SerialNumber: big.NewInt(1),
	}
	for _, tc := range []struct {
		name       string
		previous   *x509.Certificate
		advertised string
		want       string
		wantError  bool
	}{
		{name: "initial issue", advertised: "https://ca.example/renewal-info"},
		{name: "legacy server", previous: previous},
		{name: "ARI server", previous: previous, advertised: "https://ca.example/renewal-info", want: "AQ.AQ"},
		{name: "invalid prior certificate", previous: &x509.Certificate{SerialNumber: big.NewInt(1)}, advertised: "https://ca.example/renewal-info", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := renewalReplacement(tc.previous, tc.advertised)
			if got != tc.want || (err != nil) != tc.wantError {
				t.Fatalf("renewalReplacement() = %q, %v", got, err)
			}
		})
	}
}

func TestReplacementOrderPayload(t *testing.T) {
	for _, tc := range []struct {
		name, replaces string
		wantError      bool
	}{
		{name: "legacy without ARI"},
		{name: "ARI replacement", replaces: "AQ.AQ"},
		{name: "noncanonical identifier", replaces: "AQ.AQ==", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := newOrderPayload("subscriber.example.test", tc.replaces)
			if (err != nil) != tc.wantError {
				t.Fatalf("newOrderPayload error = %v", err)
			}
			if tc.wantError {
				return
			}
			var decoded map[string]json.RawMessage
			if err := json.Unmarshal(payload, &decoded); err != nil {
				t.Fatal(err)
			}
			_, present := decoded["replaces"]
			if present != (tc.replaces != "") {
				t.Fatalf("replaces presence %t for %q", present, tc.replaces)
			}
			if present {
				var value string
				if err := json.Unmarshal(decoded["replaces"], &value); err != nil || value != tc.replaces {
					t.Fatalf("replaces = %q, %v", value, err)
				}
			}
		})
	}
}

func TestNewOrderRequiresIntentAndNeverRecoversAutomatically(t *testing.T) {
	creates := 0
	flow := &Flow{
		LastReplaces: "AQ.AQ",
		OnOrder:      func(string) error { t.Fatal("uncertain order was promoted"); return nil },
		OnKnownOrder: func(string) error { t.Fatal("uncertain order gained URL"); return nil },
	}
	create := func([]byte) (*acme.Order, error) {
		creates++
		return nil, &acme.Error{Type: "urn:ietf:params:acme:error:alreadyReplaced", Detail: "replacement conflict"}
	}
	if _, err := flow.submitOrder([]byte(`{"identifiers":[]}`), create); !errors.Is(err, ErrOrder) || creates != 0 {
		t.Fatalf("newOrder ran without durable intent: %v, %d", err, creates)
	}
	prepared := 0
	flow.BeforeOrder = func(replaces string, request []byte) error {
		prepared++
		if replaces != "AQ.AQ" || len(request) == 0 || creates != 0 {
			t.Fatal("intent was not prepared before newOrder")
		}
		return nil
	}
	if _, err := flow.submitOrder([]byte(`{"identifiers":[]}`), create); !errors.Is(err, ErrOrderCreationUncertain) ||
		prepared != 1 || creates != 1 {
		t.Fatalf("alreadyReplaced was recovered or retried: %v, %d, %d", err, prepared, creates)
	}
}

func TestNewOrderUnusableResponseRetainsOnlyValidatedLocation(t *testing.T) {
	for _, tc := range []struct {
		location string
		save     bool
	}{
		{"https://mtc-demo.borealcryptosystems.com/orders/%7Eone?cursor=2", true},
		{"https://foreign.example/orders/1", false},
		{"https://mtc-demo.borealcryptosystems.com/orders/%2Fone", true},
	} {
		saved := ""
		flow := &Flow{
			DirectoryURL: directory,
			BeforeOrder:  func(string, []byte) error { return nil },
			OnKnownOrder: func(value string) error { saved = value; return nil },
			OnOrder: func(string) error {
				t.Fatal("unusable order response promoted")
				return nil
			},
		}
		calls := 0
		_, err := flow.submitOrder([]byte(`{"identifiers":[]}`),
			func([]byte) (*acme.Order, error) {
				calls++
				return nil, &ca.ACMEOrderCreationUncertainError{OrderURL: tc.location}
			})
		if !errors.Is(err, ErrOrderCreationUncertain) || calls != 1 ||
			(saved == tc.location) != tc.save ||
			strings.Contains(err.Error(), tc.location) {
			t.Fatalf("uncertain order Location mishandled: %q, %v", saved, err)
		}
	}
}

func TestNewOrderCancellationRetainsUncertainIntent(t *testing.T) {
	flow := &Flow{
		BeforeOrder: func(string, []byte) error { return nil },
		OnKnownOrder: func(string) error {
			t.Fatal("canceled request acquired a known order")
			return nil
		},
		OnOrder: func(string) error { return nil },
	}
	_, err := flow.submitOrder([]byte(`{"identifiers":[]}`),
		func([]byte) (*acme.Order, error) { return nil, context.Canceled })
	if !errors.Is(err, ErrOrderCreationUncertain) ||
		!errors.Is(err, context.Canceled) {
		t.Fatalf("canceled order lost uncertainty or cancellation: %v", err)
	}
}

const directory = "https://mtc-demo.borealcryptosystems.com/acme/mtc/directory"

func TestFinalizeCallbackBindsOrderAndCSR(t *testing.T) {
	csr := &x509.CertificateRequest{Raw: []byte{1, 2, 3}}
	expected := errors.New("lifecycle proof refused")
	called := false
	flow := Flow{Finalize: func(orderURL, endpoint string,
		observed *x509.CertificateRequest,
	) error {
		called = true
		if orderURL != "order" || endpoint != "finalize" || observed != csr {
			t.Fatal("lifecycle callback lost exact order or CSR")
		}
		return expected
	}}
	if err := flow.finalize(context.Background(), "order", "finalize", csr); err != expected || !called {
		t.Fatal("lifecycle proof callback not used")
	}
}

func TestACMEURLConfinesOriginWithoutVendorPath(t *testing.T) {
	queryDirectory := "https://mtc-demo.borealcryptosystems.com?tenant=%2Falpha"
	if !ValidDirectoryURL(queryDirectory) ||
		!sameDirectoryPath(queryDirectory,
			"https://mtc-demo.borealcryptosystems.com/orders/%2Fone") {
		t.Fatal("valid directory with opaque query or empty path rejected")
	}
	if resolved, err := resolveACMEResource(queryDirectory, queryDirectory,
		"/orders/%2Fone?cursor=2"); err != nil ||
		resolved != "https://mtc-demo.borealcryptosystems.com/orders/%2Fone?cursor=2" {
		t.Fatalf("directory response link resolution lost query or encoding: %q, %v", resolved, err)
	}
	if !sameDirectoryPath(directory,
		"https://mtc-demo.borealcryptosystems.com/acme/mtc/order/123") {
		t.Fatal("same-origin URL rejected")
	}
	if !sameDirectoryPath("https://mtc-demo.borealcryptosystems.com/directory",
		"https://mtc-demo.borealcryptosystems.com/orders/opaque") ||
		!sameOrderURL("https://mtc-demo.borealcryptosystems.com/directory",
			"https://mtc-demo.borealcryptosystems.com/orders/opaque") ||
		!sameDirectoryPath(directory,
			"https://mtc-demo.borealcryptosystems.com/resources/alternate") ||
		!sameDirectoryPath(directory,
			"https://MTC-DEMO.BOREALCRYPTOSYSTEMS.COM:443/orders/%7Eopaque?cursor=2") {
		t.Fatal("RFC resource link outside Bigfoot path rejected")
	}
	resolved, err := resolveACMEResource(directory,
		"https://mtc-demo.borealcryptosystems.com/orders/%7Eopaque",
		"../authz/%7Eone?cursor=2")
	if err != nil || resolved != "https://mtc-demo.borealcryptosystems.com/authz/%7Eone?cursor=2" {
		t.Fatalf("relative ACME link lost its encoding: %q, %v", resolved, err)
	}
	absolute := "https://mtc-demo.borealcryptosystems.com/authz/%7Eone?cursor=%2F%7e"
	resolved, err = resolveACMEResource(directory,
		"https://mtc-demo.borealcryptosystems.com/orders/1", absolute)
	if err != nil || resolved != absolute {
		t.Fatalf("absolute ACME link was rewritten: %q, %v", resolved, err)
	}
	for _, opaque := range []string{
		"https://mtc-demo.borealcryptosystems.com/acme/mtc/../other/order/123",
		"https://mtc-demo.borealcryptosystems.com/acme/mtc/%2fother",
		"https://mtc-demo.borealcryptosystems.com//orders/123",
		"https://mtc-demo.borealcryptosystems.com/orders/%250a",
		"https://mtc-demo.borealcryptosystems.com/orders/%2Fopaque",
	} {
		got, err := resolveACMEResource(directory,
			"https://mtc-demo.borealcryptosystems.com/orders/1", opaque)
		if err != nil || got != opaque {
			t.Fatalf("opaque absolute ACME URL was rewritten: %q, %v", got, err)
		}
	}
	for _, candidate := range []string{
		"http://mtc-demo.borealcryptosystems.com/acme/mtc/order/123",
		"https://other.example/acme/mtc/order/123",
		"https://mtc-demo.borealcryptosystems.com/orders/123?cursor=%GG",
		"https://user@mtc-demo.borealcryptosystems.com/orders/123",
		"https://mtc-demo.borealcryptosystems.com/orders/123#",
		"https://mtc-demo.borealcryptosystems.com:/orders/123",
		"https://mtc-demo.borealcryptosystems.com:444/orders/123",
		"https://mtc-demo.borealcryptosystems.com/orders/123?cursor=%0d%0aX-Test:yes",
		"https://mtc-demo.borealcryptosystems.com/orders/%0d%0a",
		"https://mtc-demo.borealcryptosystems.com/orders/élément",
		"https://mtc-demo.borealcryptosystems.com/orders/1?note=\u202e",
	} {
		if sameDirectoryPath(directory, candidate) {
			t.Fatalf("unsafe ACME URL accepted: %s", candidate)
		}
	}
	for _, reference := range []string{
		"https://foreign.example/authz/1",
		"//foreign.example/authz/1",
		"../authz/1?cursor=%GG",
		"../authz/1#fragment",
		"../authz/1?cursor=%0D%0A",
		"../authz/1\r\nInjected:yes",
		"https://mtc-demo.borealcryptosystems.com/authz/a|b",
		"../authz/é",
	} {
		if resolved, err := resolveACMEResource(directory,
			"https://mtc-demo.borealcryptosystems.com/orders/1",
			reference); err == nil {
			t.Fatalf("unsafe relative ACME link accepted: %q", resolved)
		}
	}
	if resolved, err := resolveACMEResource(directory,
		"https://mtc-demo.borealcryptosystems.com/orders/1",
		"../%2e%2e/authz/1"); err != nil ||
		resolved != "https://mtc-demo.borealcryptosystems.com/%2e%2e/authz/1" {
		t.Fatalf("relative reference was not resolved as RFC 3986: %q, %v", resolved, err)
	}
	if sameOrderURL("https://mtc-demo.borealcryptosystems.com/directory",
		"https://mtc-demo.borealcryptosystems.com/directory") ||
		ValidDirectoryURL("http://mtc-demo.borealcryptosystems.com/directory") ||
		sameDirectoryPath(directory,
			"https://mtc-demo.borealcryptosystems.com/"+strings.Repeat("x", maxACMEURLBytes)) {
		t.Fatal("invalid ACME URL accepted")
	}
}

func TestPersistedAccountURLRequiresApprovedExactOrigin(t *testing.T) {
	const directory = "https://ca.example/directory?tenant=%2Falpha"
	if ValidDirectoryURL("https://%C3%A9.example/directory") ||
		ValidDirectoryURL("https://%25evil.example/directory") {
		t.Fatal("percent-encoded ACME host accepted before origin check")
	}
	if !ValidApprovedResourceURL(directory, nil,
		"https://ca.example/account/%2Fone?cursor=%25") ||
		!ValidApprovedResourceURL(directory, []string{"https://accounts.example"},
			"https://accounts.example/account/one") {
		t.Fatal("approved opaque account URL rejected")
	}
	for _, candidate := range []string{
		"https://foreign.example/account/one",
		"https://%C3%A9.example/account/one",
		"https://%25evil.example/account/one",
		"https://ca.example:/account/one",
		"https://ca.example/account/one#",
		"https://user@ca.example/account/one",
		"https://ca.example/account/%0d%0a",
		"https://ca%2Fother.example/account/one",
		"https://ca%20other.example/account/one",
		"https://ca%2Eexample/account/one",
		"https://[::1/account/one",
	} {
		if ValidApprovedResourceURL(directory, nil, candidate) {
			t.Fatalf("unapproved account URL accepted: %q", candidate)
		}
	}
}

func TestApprovedMTCResourceOriginsPreserveExactURLs(t *testing.T) {
	const directory = "https://ca.example/directory?tenant=%2Fone"
	const orderURL = "https://orders.example:8443/order/%2Fone?cursor=%25"
	allowed := []string{"https://orders.example:8443", "https://certs.example"}
	if !ValidApprovedResourceURL(directory, allowed, orderURL) {
		t.Fatal("approved order URL rejected")
	}
	order := &acme.Order{
		AuthorizationURLs: []string{"../authz/%2Fone?cursor=%25"},
		FinalizeURL:       "https://ca.example/finalize/%25two",
		CertificateURL:    "https://certs.example/cert/%2Fone?format=%25",
	}
	got, err := normalizeOrderResourcesApproved(directory, allowed, orderURL, order)
	if err != nil || got.AuthorizationURLs[0] !=
		"https://orders.example:8443/authz/%2Fone?cursor=%25" ||
		got.FinalizeURL != order.FinalizeURL ||
		got.CertificateURL != order.CertificateURL {
		t.Fatalf("approved resource was rewritten or rejected: %#v, %v", got, err)
	}
	for _, bad := range []string{
		"https://unlisted.example/order/1",
		"http://orders.example:8443/order/1",
		"https://user@orders.example:8443/order/1",
		"https://orders.example:8443:/order/1",
		"https://orders.example:8443/order/1#",
		"https://orders.example:8443/order/%0d%0a",
	} {
		if ValidApprovedResourceURL(directory, allowed, bad) {
			t.Fatalf("unsafe resource accepted: %q", bad)
		}
	}
	if ValidApprovedResourceURL(directory, append(allowed, "https://evil.example/path"), orderURL) {
		t.Fatal("invalid allowlist accepted because the primary URL matched")
	}
}

func TestDirectoryCannotBecomeCertificateResource(t *testing.T) {
	const directory = "https://ca.example/directory?tenant=%2Fone"
	flow := Flow{DirectoryURL: directory,
		AllowedOrigins: []string{"https://certs.example"}}
	if flow.approvedResource(directory) {
		t.Fatal("directory endpoint accepted as certificate or alternate URL")
	}
	order := &acme.Order{
		FinalizeURL:    "https://ca.example/finalize/one",
		CertificateURL: directory,
	}
	if _, err := normalizeOrderResourcesApproved(directory, flow.AllowedOrigins,
		"https://ca.example/order/one", order); !errors.Is(err, ErrOrder) {
		t.Fatalf("directory certificate URL passed order normalization: %v", err)
	}
	order.CertificateURL = "https://certs.example/cert/one"
	if _, err := normalizeOrderResourcesApproved(directory, flow.AllowedOrigins,
		"https://ca.example/order/one", order); err != nil {
		t.Fatalf("distinct approved certificate URL rejected: %v", err)
	}
}

func TestAdditionalACMEOriginRequiresExactHTTPSOrigin(t *testing.T) {
	for _, value := range []string{"https://accounts.example", "https://accounts.example/",
		"https://accounts.example:8443"} {
		if !ValidAdditionalOrigin(value) {
			t.Fatalf("valid additional origin rejected: %q", value)
		}
	}
	for _, value := range []string{"http://accounts.example", "https://accounts.example/account",
		"https://accounts.example/?tenant=1", "https://accounts.example/#",
		"https://accounts.example:", "https://%C3%A9.example",
		"https://user@accounts.example"} {
		if ValidAdditionalOrigin(value) {
			t.Fatalf("invalid additional origin accepted: %q", value)
		}
	}
}

func TestOrderLinksResolveAgainstRepresentationBeforeSigning(t *testing.T) {
	const orderURL = "https://mtc-demo.borealcryptosystems.com/orders/%7Eone?view=full"
	order := &acme.Order{
		AuthorizationURLs: []string{"../authz/%7Eone?cursor=2"},
		FinalizeURL:       "finalize/%7Eone",
		CertificateURL:    "../cert/%7Eone?download=1",
	}
	resolved, err := normalizeOrderResources(directory, orderURL, order)
	if err != nil ||
		resolved.AuthorizationURLs[0] != "https://mtc-demo.borealcryptosystems.com/authz/%7Eone?cursor=2" ||
		resolved.FinalizeURL != "https://mtc-demo.borealcryptosystems.com/orders/finalize/%7Eone" ||
		resolved.CertificateURL != "https://mtc-demo.borealcryptosystems.com/cert/%7Eone?download=1" ||
		resolved.ID != orderURL {
		t.Fatalf("order links were not resolved exactly: %#v, %v", resolved, err)
	}
	if order.AuthorizationURLs[0] != "../authz/%7Eone?cursor=2" {
		t.Fatal("source order was mutated")
	}
	for _, bad := range []string{"https://foreign.example/authz/1", "../authz/%GG", "../authz/1?cursor=%0d"} {
		order.AuthorizationURLs[0] = bad
		if _, err := normalizeOrderResources(directory, orderURL, order); err == nil {
			t.Fatalf("hostile order link accepted: %q", bad)
		}
	}
}

func TestOrderMetadataBindsExactDomainAndPath(t *testing.T) {
	order := &acme.Order{
		Status: acme.StatusPending,
		Identifiers: []acme.Identifier{{Type: acme.DNS,
			Value: "subscriber.example.test"}},
		AuthorizationURLs: []string{
			"https://mtc-demo.borealcryptosystems.com/acme/mtc/authz/1",
		},
		FinalizeURL: "https://mtc-demo.borealcryptosystems.com/acme/mtc/finalize/1",
		ExpiresAt:   time.Now().Add(time.Hour),
	}
	if !validOrder(order, "subscriber.example.test", directory,
		acme.StatusPending) {
		t.Fatal("expected order rejected")
	}
	order.Identifiers[0].Value = "other.example.test"
	if validOrder(order, "subscriber.example.test", directory,
		acme.StatusPending) {
		t.Fatal("another subscriber's order accepted")
	}
	order.Identifiers[0].Value = "subscriber.example.test"
	order.ExpiresAt = time.Now().Add(-time.Second)
	if validOrder(order, "subscriber.example.test", directory,
		acme.StatusPending) {
		t.Fatal("expired order accepted")
	}
}

func TestReadyOrderWithReusedAuthorizationIsKnown(t *testing.T) {
	order := &acme.Order{
		Status: acme.StatusReady,
		Identifiers: []acme.Identifier{{Type: acme.DNS,
			Value: "subscriber.example.test"}},
		FinalizeURL: "https://mtc-demo.borealcryptosystems.com/finalize/1",
	}
	if !validOrderIdentity(order, "subscriber.example.test", directory) {
		t.Fatal("ready order without repeated authz link was refused")
	}
	order.Status = acme.StatusPending
	order.ExpiresAt = time.Now().Add(time.Hour)
	if validOrderIdentity(order, "subscriber.example.test", directory) {
		t.Fatal("pending order without authz was accepted")
	}
	order.AuthorizationURLs = []string{"https://mtc-demo.borealcryptosystems.com/authz/1"}
	order.ExpiresAt = time.Time{}
	if validOrderIdentity(order, "subscriber.example.test", directory) {
		t.Fatal("pending order without expiry was accepted")
	}
}

func TestResumeOrderStatusActions(t *testing.T) {
	for _, test := range []struct {
		status acme.Status
		want   resumeAction
	}{
		{acme.StatusPending, resumeAuthorize},
		{acme.StatusReady, resumeFinalize},
		{acme.StatusProcessing, resumeWaitValid},
		{acme.StatusValid, resumeReadValid},
	} {
		got, err := actionForOrderStatus(test.status)
		if err != nil || got != test.want {
			t.Fatalf("status %s selected %v, %v", test.status, got, err)
		}
	}
	for _, status := range []acme.Status{acme.StatusInvalid, "unknown", ""} {
		if _, err := actionForOrderStatus(status); !errors.Is(err, ErrOrder) {
			t.Fatalf("terminal or unknown status %s resumed: %v", status, err)
		}
	}
}

func TestKnownOrderErrorDoesNotExposeURL(t *testing.T) {
	const known = "https://mtc-demo.borealcryptosystems.com/orders/%7Eone?token=%2Fsecret"
	err := knownOrderError()
	if !errors.Is(err, ErrOrderCreationUncertain) ||
		strings.Contains(err.Error(), known) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("known Location leaked from uncertain result: %v", err)
	}
}

func TestValidatedLocationIsDurableBeforeOrderPromotion(t *testing.T) {
	const known = "https://mtc-demo.borealcryptosystems.com/orders/%7Eone?cursor=2"
	var steps []string
	flow := &Flow{
		DirectoryURL: directory,
		Domain:       "subscriber.example.test",
		OnKnownOrder: func(value string) error {
			if value != known {
				t.Fatalf("wrong known URL: %q", value)
			}
			steps = append(steps, "known")
			return nil
		},
		OnOrder: func(value string) error {
			steps = append(steps, "pending")
			return nil
		},
	}
	ready := &acme.Order{
		Status: acme.StatusReady,
		Identifiers: []acme.Identifier{{Type: acme.DNS,
			Value: flow.Domain}},
		FinalizeURL: "../finalize/one",
	}
	if err := flow.acceptCreatedOrder(known, ready); err != nil ||
		!slices.Equal(steps, []string{"known", "pending"}) {
		t.Fatalf("ready order not persisted: %v %v", steps, err)
	}
	steps = nil
	wrong := *ready
	wrong.Identifiers = []acme.Identifier{{Type: acme.DNS, Value: "other.example"}}
	if err := flow.acceptCreatedOrder(known, &wrong); !errors.Is(err, ErrOrderCreationUncertain) ||
		!slices.Equal(steps, []string{"known"}) {
		t.Fatalf("untrusted order was promoted or known URL lost: %v %v", steps, err)
	}
}

func TestChallengeRequiresOneBoundHTTP01(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString(
		bytes.Repeat([]byte{7}, 16))
	authz := &acme.Authorization{
		Identifier: acme.Identifier{
			Type: acme.DNS, Value: "subscriber.example.test",
		},
		Status:    acme.StatusPending,
		ExpiresAt: time.Now().Add(time.Minute),
		Challenges: []*acme.Challenge{{
			Type: acme.HTTP01, Status: acme.StatusPending,
			Token: token,
			URL:   "https://mtc-demo.borealcryptosystems.com/acme/mtc/challenge/1",
		}},
	}
	if !validAuthorization(authz, "subscriber.example.test") {
		t.Fatal("matching authorization rejected")
	}
	if _, err := pendingHTTP01(authz, directory); err != nil {
		t.Fatalf("matching challenge rejected: %v", err)
	}
	authz.Challenges = append(authz.Challenges, authz.Challenges[0])
	if _, err := pendingHTTP01(authz, directory); err == nil {
		t.Fatal("ambiguous challenge accepted")
	}
	authz.Challenges = authz.Challenges[:1]
	authz.Challenges[0].Token = "not-base64url"
	if _, err := pendingHTTP01(authz, directory); err == nil {
		t.Fatal("malformed challenge token accepted")
	}
	authz.ExpiresAt = time.Now().Add(-time.Second)
	if validAuthorization(authz, "subscriber.example.test") {
		t.Fatal("expired authorization accepted")
	}
}
