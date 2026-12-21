// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"strings"

	"github.com/BorealCryptosystems/boreal-acme/internal/acme"
	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/dnsidentity"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
)

var errGenericAuthorization = errors.New("ACME authorization operation failed or remains uncertain")
var errGenericAuthorizationPending = errors.New("ACME authorization mutation has an unresolved durable intent")

type genericAuthorizationArgs struct {
	operation string
	config    string
	domain    string
	url       string
}

type genericAuthorizationChallengeOutput struct {
	Type   acme.ChallengeType `json:"type"`
	Status acme.Status        `json:"status"`
	URL    string             `json:"url"`
	Token  string             `json:"token,omitempty"`
}

type genericAuthorizationOutput struct {
	AuthorizationURL string                                `json:"authorizationURL"`
	Identifier       acme.Identifier                       `json:"identifier"`
	Status           acme.Status                           `json:"status"`
	Wildcard         bool                                  `json:"wildcard,omitempty"`
	Challenges       []genericAuthorizationChallengeOutput `json:"challenges,omitempty"`
}

func parseGenericAuthorizationArgs(args []string) (genericAuthorizationArgs, error) {
	if len(args) < 2 || args[0] != "authorization" {
		return genericAuthorizationArgs{}, errGenericACMEConfig
	}
	result := genericAuthorizationArgs{operation: args[1]}
	switch result.operation {
	case "show", "deactivate", "preauthorize":
	default:
		return genericAuthorizationArgs{}, errGenericACMEConfig
	}
	seen := make(map[string]bool)
	for index := 2; index < len(args); index++ {
		name, inlineValue, inline := strings.Cut(args[index], "=")
		if seen[name] || !strings.HasPrefix(name, "--") {
			return genericAuthorizationArgs{}, errGenericACMEConfig
		}
		seen[name] = true
		if name != "--config" && name != "--domain" &&
			name != "--authorization-url" {
			return genericAuthorizationArgs{}, errGenericACMEConfig
		}
		if inline {
			if inlineValue == "" {
				return genericAuthorizationArgs{}, errGenericACMEConfig
			}
			continue
		}
		index++
		if index >= len(args) || args[index] == "" {
			return genericAuthorizationArgs{}, errGenericACMEConfig
		}
	}
	flags := flag.NewFlagSet("authorization", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&result.config, "config", "", "owner-only ACME configuration")
	flags.StringVar(&result.domain, "domain", "", "DNS identifier")
	flags.StringVar(&result.url, "authorization-url", "", "authorization resource URL")
	if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || result.config == "" {
		return genericAuthorizationArgs{}, errGenericACMEConfig
	}
	if result.operation == "preauthorize" {
		if !validGenericAuthorizationDNS(result.domain) || result.url != "" {
			return genericAuthorizationArgs{}, errGenericACMEConfig
		}
	} else if result.url == "" || result.domain != "" {
		return genericAuthorizationArgs{}, errGenericACMEConfig
	}
	return result, nil
}

func runGenericACMEAuthorization(ctx context.Context, args []string, output io.Writer) error {
	return runProfileACMEAuthorization(ctx, args, output, false)
}

func runProfileACMEAuthorization(ctx context.Context, args []string,
	output io.Writer, mtc bool,
) (result error) {
	if ctx == nil || output == nil {
		return errGenericACMEConfig
	}
	parsed, err := parseGenericAuthorizationArgs(args)
	if err != nil {
		return err
	}
	config, timeout, err := loadACMEProfileConfig(parsed.config, mtc)
	if err != nil {
		return err
	}
	requestContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	store, err := config.openStore()
	if err != nil {
		return errGenericAuthorization
	}
	defer func() {
		if store != nil {
			result = errors.Join(result, store.Close())
		}
	}()
	key, record, err := loadGenericAccount(store, config, false)
	if err != nil || record.Phase != genericstate.Active || record.AccountURL == "" ||
		!acmeflow.ValidApprovedResourceURL(config.DirectoryURL,
			config.AllowedOrigins, record.AccountURL) {
		return errGenericAuthorization
	}
	intent, intentErr := store.ReadAuthorizationIntent()
	if intentErr != nil && !errors.Is(intentErr, os.ErrNotExist) ||
		intentErr == nil && intent.AccountURL != record.AccountURL {
		return errGenericAuthorization
	}
	if parsed.operation != "show" && intentErr == nil {
		return errGenericAuthorizationPending
	}
	if parsed.operation == "show" && intentErr == nil &&
		intent.KnownResultURL != parsed.url && intent.AuthorizationURL != parsed.url {
		return errGenericAuthorizationPending
	}
	roots, err := genericACMERoots(config.RootCAFile)
	if err != nil {
		return err
	}
	identity, err := genericACMEClientIdentity(config)
	if err != nil {
		return err
	}
	client, err := ca.NewGenericACMEClientWithContext(requestContext,
		ca.GenericACMEClientConfig{
			DirectoryURL:              config.DirectoryURL,
			AccountKey:                key,
			AllowedOrigins:            config.AllowedOrigins,
			RootCAs:                   roots,
			ClientCertificate:         identity,
			Timeout:                   timeout,
			AllowMissingAccountOrders: config.MTCIssuanceOnly,
		})
	if err != nil {
		return errGenericAuthorization
	}
	account, err := client.RecoverExistingACMEAccountContext(requestContext)
	if err != nil || account == nil || account.Status != acme.StatusValid ||
		client.AccountURL() != record.AccountURL {
		return errGenericAuthorization
	}
	var authorization *acme.Authorization
	switch parsed.operation {
	case "show":
		authorization, err = client.GetGenericAuthorizationContext(requestContext, parsed.url)
		if err != nil {
			return errGenericAuthorization
		}
		if intentErr == nil && authorizationIntentResolved(intent, authorization) {
			if err := store.ClearAuthorizationIntent(intent); err != nil {
				return errGenericAuthorization
			}
		}
	case "deactivate":
		authorization, err = client.GetGenericAuthorizationContext(requestContext, parsed.url)
		if err != nil {
			return errGenericAuthorization
		}
		if authorization.Status == acme.StatusDeactivated {
			break
		}
		if authorization.Status != acme.StatusPending && authorization.Status != acme.StatusValid {
			return errGenericAuthorization
		}
		intent = genericstate.AuthorizationIntent{
			FormatVersion:    1,
			Operation:        "deactivate",
			AccountURL:       record.AccountURL,
			AuthorizationURL: parsed.url,
		}
		if err := store.CreateAuthorizationIntent(intent); err != nil {
			return errGenericAuthorization
		}
		authorization, err = client.DeactivateGenericAuthorizationContext(requestContext, parsed.url)
		if err != nil {
			if definitiveGenericAuthorizationRejection(err) {
				if store.ClearAuthorizationIntent(intent) != nil {
					return errGenericAuthorizationPending
				}
				return errGenericAuthorization
			}
			return errGenericAuthorizationPending
		}
		authorization, err = client.GetGenericAuthorizationContext(requestContext, parsed.url)
		if err != nil || !authorizationIntentResolved(intent, authorization) {
			return errGenericAuthorizationPending
		}
		if err := store.ClearAuthorizationIntent(intent); err != nil {
			return errGenericAuthorizationPending
		}
	case "preauthorize":
		if directory, directoryErr := client.GetDirectory(); directoryErr != nil ||
			directory.NewAuthz == "" {
			return errGenericAuthorization
		}
		intent = genericstate.AuthorizationIntent{
			FormatVersion: 1,
			Operation:     "preauthorize",
			AccountURL:    record.AccountURL,
			Identifier:    parsed.domain,
		}
		if err := store.CreateAuthorizationIntent(intent); err != nil {
			return errGenericAuthorization
		}
		authorization, err = client.PreauthorizeGenericDNSContext(requestContext, parsed.domain)
		if err != nil {
			var uncertain *ca.ACMEAuthorizationCreationUncertainError
			if errors.As(err, &uncertain) && uncertain.AuthorizationURL != "" {
				if _, saveErr := store.SetKnownAuthorizationResult(intent,
					uncertain.AuthorizationURL); saveErr != nil {
					return errGenericAuthorizationPending
				}
			}
			if definitiveGenericAuthorizationRejection(err) {
				if store.ClearAuthorizationIntent(intent) != nil {
					return errGenericAuthorizationPending
				}
				return errGenericAuthorization
			}
			return errGenericAuthorizationPending
		}
		if err := store.ClearAuthorizationIntent(intent); err != nil {
			return errGenericAuthorizationPending
		}
	}
	completed := genericAuthorizationOutput{
		AuthorizationURL: authorization.ID,
		Identifier:       authorization.Identifier,
		Status:           authorization.Status,
		Wildcard:         authorization.Wildcard,
	}
	for _, challenge := range authorization.Challenges {
		completed.Challenges = append(completed.Challenges,
			genericAuthorizationChallengeOutput{
				Type:   challenge.Type,
				Status: challenge.Status,
				URL:    challenge.URL,
				Token:  challenge.Token,
			})
	}
	closeErr := store.Close()
	store = nil
	if closeErr != nil {
		return errGenericAuthorization
	}
	return json.NewEncoder(output).Encode(completed)
}

func authorizationIntentResolved(intent genericstate.AuthorizationIntent,
	authorization *acme.Authorization,
) bool {
	if authorization == nil {
		return false
	}
	switch intent.Operation {
	case "deactivate":
		return authorization.ID == intent.AuthorizationURL &&
			authorization.Status == acme.StatusDeactivated
	case "preauthorize":
		return authorization.ID == intent.KnownResultURL &&
			authorization.Identifier.Type == acme.DNS &&
			dnsidentity.EqualResponseName(authorization.Identifier.Value,
				intent.Identifier)
	default:
		return false
	}
}

// Only a typed client-side refusal can release an intent without a follow-up
// resource read. An unknown outcome, including userActionRequired, stays
// durable so a later command cannot issue another mutation silently.
func definitiveGenericAuthorizationRejection(err error) bool {
	var creationUncertain *ca.ACMEAuthorizationCreationUncertainError
	var mutationUncertain *ca.ACMEMutationOutcomeUncertainError
	var problem *ca.GenericACMEProblemError
	return !errors.As(err, &creationUncertain) &&
		!errors.As(err, &mutationUncertain) &&
		errors.As(err, &problem) && problem.HTTPStatus >= 400 &&
		problem.HTTPStatus < 500 && problem.HTTPStatus != 408 &&
		problem.HTTPStatus != 429 &&
		problem.Type != "urn:ietf:params:acme:error:userActionRequired"
}

func validGenericAuthorizationDNS(name string) bool {
	if len(name) < 3 || len(name) > 253 || strings.ToLower(name) != name ||
		!strings.Contains(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' ||
			label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if character != '-' && (character < 'a' || character > 'z') &&
				(character < '0' || character > '9') {
				return false
			}
		}
	}
	return true
}
