// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package acmeclient

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/boreal-acme/internal/acme"
)

func TestExplicitMissingAccountOrdersCompatibility(t *testing.T) {
	response := func(body string) *http.Response {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"Content-Type": {"application/json"},
				"Location":     {"https://ca.example/account/1"},
			},
			Body: io.NopCloser(strings.NewReader(body)),
		}
	}
	client := &ACMEClient{
		dirLoc: "https://ca.example/directory",

		allowMissingAccountOrders: true,
	}
	account, err := client.selectGenericACMEAccountStatus(
		response(`{"status":"valid"}`), true)
	if err != nil || account.OrdersURL != "" {
		t.Fatalf("explicit missing orders option failed: %v", err)
	}
	if _, err := client.GetAccountOrders(); err == nil {
		t.Fatal("missing orders URL produced an order list")
	}
	if _, err := client.readGenericAccountResponse(
		response(`{"status":"valid"}`), acme.StatusValid); err != nil {
		t.Fatalf("explicit compatibility failed for account read: %v", err)
	}
	client = &ACMEClient{
		dirLoc: "https://ca.example/directory",

		allowMissingAccountOrders: true,
	}
	if _, err := client.selectGenericACMEAccountStatus(
		response(`{"status":"valid","orders":"https://other.example/orders"}`),
		true); err == nil {
		t.Fatal("foreign orders URL accepted")
	}
	strict := &ACMEClient{
		dirLoc: "https://ca.example/directory",
	}
	if _, err := strict.selectGenericACMEAccountStatus(
		response(`{"status":"valid"}`), true); err == nil {
		t.Fatal("default client accepted missing orders URL")
	}
}
