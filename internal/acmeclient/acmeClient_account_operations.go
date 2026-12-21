// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package acmeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/BorealCryptosystems/boreal-acme/internal/acme"
)

// GetGenericACMEAccountContext reads the account with a cancelable request.
func (c *ACMEClient) GetGenericACMEAccountContext(ctx context.Context) (*acme.Account, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("generic ACME account is unavailable")
	}
	if err := c.lockAccountOperationContext(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if err := c.requireSelectedGenericAccount(); err != nil {
		return nil, err
	}
	response, err := c.postWithAcceptContext(ctx, nil, c.kid, "application/json", withKid(c))
	if err != nil {
		return nil, err
	}
	account, err := c.parseGenericAccountResponse(response, "")
	if err != nil {
		return nil, err
	}
	if c.acc.Status != acme.StatusValid && account.Status == acme.StatusValid {
		return nil, errors.New("inactive ACME account cannot become valid again")
	}
	if err := c.storeGenericACMEAccount(account); err != nil {
		return nil, err
	}
	return account, nil
}

// UpdateGenericACMEAccountContext updates contacts with a cancelable request.
func (c *ACMEClient) UpdateGenericACMEAccountContext(ctx context.Context, contacts []string) (*acme.Account, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c == nil || contacts == nil {
		return nil, errors.New("generic ACME account contacts must be explicit")
	}
	if err := c.lockAccountOperationContext(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if err := c.requireSelectedGenericAccount(); err != nil {
		return nil, err
	}
	if c.acc.Status != acme.StatusValid {
		return nil, errors.New("generic ACME account is not valid")
	}
	if err := validateGenericACMEContacts(contacts); err != nil {
		return nil, err
	}
	requested := slices.Clone(contacts)
	payload, err := json.Marshal(struct {
		Contact []string `json:"contact"`
	}{Contact: requested})
	if err != nil {
		return nil, errors.New("cannot encode ACME account contacts")
	}
	response, err := c.postWithAcceptContext(ctx, payload, c.kid, "application/json", withKid(c))
	if err != nil {
		return nil, err
	}
	account, err := c.parseGenericAccountResponse(response, acme.StatusValid)
	if err != nil {
		return nil, err
	}
	actual := slices.Clone(account.Contact)
	slices.Sort(requested)
	slices.Sort(actual)
	if !slices.Equal(requested, actual) {
		return nil, errors.New("ACME account response did not confirm requested contacts")
	}
	if err := c.storeGenericACMEAccount(account); err != nil {
		return nil, err
	}
	return account, nil
}

// DeactivateGenericACMEAccountContext deactivates with a cancelable request.
func (c *ACMEClient) DeactivateGenericACMEAccountContext(ctx context.Context) (*acme.Account, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("generic ACME account is unavailable")
	}
	if err := c.lockAccountOperationContext(ctx); err != nil {
		return nil, err
	}
	defer c.accountOperationMu.Unlock()
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if err := c.requireSelectedGenericAccount(); err != nil {
		return nil, err
	}
	if c.acc.Status != acme.StatusValid {
		return nil, errors.New("generic ACME account is not valid")
	}
	payload := []byte(`{"status":"deactivated"}`)
	response, err := c.postWithAcceptContext(ctx, payload, c.kid, "application/json", withKid(c))
	if err != nil {
		return nil, err
	}
	return c.readGenericAccountResponse(response, acme.StatusDeactivated)
}

func (c *ACMEClient) requireSelectedGenericAccount() error {
	if c.acc == nil || c.kid == "" || c.Key == nil || c.dir == nil {
		return errors.New("generic ACME account is not selected")
	}
	return c.validateAccountURL(c.kid)
}

func (c *ACMEClient) readGenericAccountResponse(response *http.Response,
	want acme.Status,
) (*acme.Account, error) {
	account, err := c.parseGenericAccountResponse(response, want)
	if err != nil {
		return nil, err
	}
	if err := c.storeGenericACMEAccount(account); err != nil {
		return nil, err
	}
	return account, nil
}

func (c *ACMEClient) parseGenericAccountResponse(response *http.Response,
	want acme.Status,
) (*acme.Account, error) {
	if response == nil || response.Body == nil {
		return nil, errors.New("ACME account response is missing")
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		return nil, c.readGenericACMEProblem(response)
	}
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("ACME account returned an unexpected status")
	}
	locations := response.Header.Values("Location")
	if len(locations) > 1 || (len(locations) == 1 && locations[0] != c.kid) {
		return nil, errors.New("ACME account response identifies another account")
	}
	var account acme.Account
	if err := readStrictACMEJSON(response, &account); err != nil {
		return nil, err
	}
	if want != "" && account.Status != want {
		return nil, errors.New("ACME account response has an unexpected status")
	}
	if account.Status != acme.StatusValid && account.Status != acme.StatusDeactivated &&
		account.Status != acme.StatusRevoked {
		return nil, errors.New("ACME account response has an invalid status")
	}
	if !c.validAccountOrdersURL(account.OrdersURL) {
		return nil, errors.New("ACME account response has an invalid orders URL")
	}
	return &account, nil
}
