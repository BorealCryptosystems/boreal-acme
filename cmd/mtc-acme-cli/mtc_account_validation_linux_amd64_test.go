// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	acmeAPI "github.com/BorealCryptosystems/boreal-acme/internal/acme/api"
	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

func TestMTCRegistrationRequiresAdvertisedTermsAndEAB(t *testing.T) {
	const terms = "https://ca.example/terms?version=2#section"
	config := genericACMEConfig{TermsOfServiceURL: terms,
		EABKeyID: "assigned", EABMACKeyFile: "/protected/eab.key"}
	directory := &acmeAPI.Directory{Meta: &acmeAPI.Meta{
		TermsOfService: terms, ExternalAccountRequired: true,
	}}
	if err := validateRegistrationDirectory(config, directory); err != nil {
		t.Fatalf("matching advertised requirements rejected: %v", err)
	}
	for _, change := range []struct {
		name      string
		config    genericACMEConfig
		directory *acmeAPI.Directory
	}{
		{"different terms", genericACMEConfig{TermsOfServiceURL: "https://ca.example/old",
			EABKeyID: "assigned", EABMACKeyFile: "/protected/eab.key"}, directory},
		{"no EAB", genericACMEConfig{TermsOfServiceURL: terms}, directory},
		{"incomplete EAB", genericACMEConfig{TermsOfServiceURL: terms,
			EABKeyID: "assigned"}, directory},
		{"missing directory", config, nil},
		{"no advertised terms", config, &acmeAPI.Directory{}},
	} {
		t.Run(change.name, func(t *testing.T) {
			if !errors.Is(validateRegistrationDirectory(change.config,
				change.directory), errGenericACMEConfig) {
				t.Fatal("unmet ACME registration requirements were accepted")
			}
		})
	}
}

func TestMTCAccountCanceledBeforeStateCreation(t *testing.T) {
	config, path := mtcAccountFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var output bytes.Buffer
	err := runCLI(ctx, []string{"mtc", "account", "register",
		"--config=" + path}, &output)
	if !errors.Is(err, context.Canceled) || output.Len() != 0 {
		t.Fatalf("canceled registration touched state: %v, %q", err, output.String())
	}
	for _, name := range []string{".state-kind", "account"} {
		if _, err := os.Lstat(filepath.Join(config.StateDirectory, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("canceled registration created %s: %v", name, err)
		}
	}
}

func TestMTCAccountAndIssueShareParentLock(t *testing.T) {
	config, path := mtcAccountFixture(t)
	if err := os.WriteFile(config.CARoot, []byte("root fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(config.StateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	type result struct {
		name string
		err  error
	}
	results := make(chan result, 2)
	for _, sample := range []struct {
		name string
		args []string
	}{
		{"account", []string{"mtc", "account", "register", "--config=" + path}},
		{"issue", []string{"mtc", "issue", "--config=" + path}},
	} {
		go func() {
			results <- result{sample.name, runCLI(ctx, sample.args, &bytes.Buffer{})}
		}()
	}
	for range 2 {
		select {
		case got := <-results:
			if got.name == "account" && !errors.Is(got.err, errMTCStateUnavailable) ||
				got.name == "issue" && !errors.Is(got.err, state.ErrState) {
				t.Fatalf("%s bypassed shared parent lock: %v", got.name, got.err)
			}
		case <-ctx.Done():
			t.Fatal("MTC operations did not refuse a held parent lock")
		}
	}
	if _, err := os.Lstat(filepath.Join(config.StateDirectory, "account")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("account command bypassed parent lock and created state: %v", err)
	}
}

func TestMTCAccountFailureStopsWatcher(t *testing.T) {
	for _, err := range []error{errMTCAccount, errMTCLocalTLSRoot} {
		if !watchRequiresOperator(err) ||
			!strings.Contains(retryCategory(err), "operator action required") {
			t.Fatalf("account failure would retry forever: %v", err)
		}
	}
	if watchRequiresOperator(errors.New("temporary network problem")) {
		t.Fatal("unrelated temporary error stopped watcher")
	}
	if constructed := mtcAccountUnavailable(context.Background()); !errors.Is(constructed, errMTCAccountUnavailable) ||
		watchRequiresOperator(constructed) {
		t.Fatal("client construction failure would stop the watcher")
	}
	for _, err := range []error{
		errMTCAccountUnavailable,
		&ca.ACMEMutationOutcomeUncertainError{},
		&ca.GenericACMEProblemError{HTTPStatus: 429,
			Type: "urn:ietf:params:acme:error:rateLimited"},
		&ca.GenericACMEProblemError{HTTPStatus: 503,
			Type: "urn:ietf:params:acme:error:serverInternal"},
	} {
		classified := classifyMTCAccountRecoveryError(context.Background(), err)
		if !errors.Is(classified, errMTCAccountUnavailable) ||
			watchRequiresOperator(classified) {
			t.Fatalf("temporary account lookup would stop watcher: %v", classified)
		}
	}
	for _, problem := range []*ca.GenericACMEProblemError{
		{HTTPStatus: 400, Type: "urn:ietf:params:acme:error:accountDoesNotExist"},
		{HTTPStatus: 404, Type: "urn:ietf:params:acme:error:accountDoesNotExist"},
		{HTTPStatus: 401, Type: "urn:ietf:params:acme:error:unauthorized"},
		{HTTPStatus: 403, Type: "urn:ietf:params:acme:error:unauthorized"},
		{HTTPStatus: 403, Type: "urn:ietf:params:acme:error:userActionRequired"},
	} {
		classified := classifyMTCAccountRecoveryError(context.Background(), problem)
		if !errors.Is(classified, errMTCAccount) ||
			!watchRequiresOperator(classified) {
			t.Fatalf("permanent account refusal was retried: %v", classified)
		}
	}
	if classified := classifyMTCAccountRecoveryError(context.Background(),
		&ca.GenericACMEProblemError{HTTPStatus: 503,
			Type: "urn:ietf:params:acme:error:accountDoesNotExist"}); !errors.Is(classified, errMTCAccountUnavailable) {
		t.Fatal("contradictory 5xx was treated as proof of absent account")
	}
	for _, problem := range []*ca.GenericACMEProblemError{
		{HTTPStatus: 403, Type: "urn:ietf:params:acme:error:accountDoesNotExist"},
		{HTTPStatus: 400, Type: "urn:ietf:params:acme:error:userActionRequired"},
		{HTTPStatus: 429, Type: "urn:ietf:params:acme:error:unauthorized"},
	} {
		if classified := classifyMTCAccountRecoveryError(context.Background(), problem); !errors.Is(classified, errMTCAccountUnavailable) {
			t.Fatal("contradictory status/type was treated as permanent account proof")
		}
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if classified := classifyMTCAccountRecoveryError(canceled, errors.New("transport")); !errors.Is(classified, context.Canceled) ||
		!errors.Is(classified, errMTCAccountUnavailable) {
		t.Fatal("canceled account lookup lost its cancellation")
	}
	withLinks := classifyMTCAccountRecoveryError(context.Background(),
		&ca.GenericACMEProblemError{HTTPStatus: 403,
			Type:        "urn:ietf:params:acme:error:userActionRequired",
			TermsURL:    "https://ca.example/terms",
			InstanceURL: "https://ca.example/action"})
	if !errors.Is(withLinks, errMTCAccount) ||
		!strings.Contains(withLinks.Error(), "https://ca.example/action") {
		t.Fatal("validated human action links were not available for diagnosis")
	}
	oneLink := classifyMTCAccountRecoveryError(context.Background(),
		&ca.GenericACMEProblemError{HTTPStatus: 403,
			Type:     "urn:ietf:params:acme:error:userActionRequired",
			TermsURL: "https://ca.example/terms"})
	if !errors.Is(oneLink, errMTCAccount) ||
		strings.Contains(oneLink.Error(), "https://ca.example/terms") {
		t.Fatal("partial human action link was displayed")
	}
}

func TestMissingMTCACMETLSRootNeedsOperator(t *testing.T) {
	config, _ := mtcAccountFixture(t)
	if _, err := openWorkflow(config, durations{}); !errors.Is(err, errMTCLocalTLSRoot) {
		t.Fatalf("missing local TLS root had misleading account error: %v", err)
	}
}

func TestMTCAccountUsageHasConfigurationDiagnostic(t *testing.T) {
	var output bytes.Buffer
	err := runCLI(context.Background(), []string{"mtc", "account", "unknown"},
		&output)
	if !errors.Is(err, errGenericACMEConfig) || output.Len() != 0 {
		t.Fatalf("invalid account usage was reported as uncertain state: %v", err)
	}
}
