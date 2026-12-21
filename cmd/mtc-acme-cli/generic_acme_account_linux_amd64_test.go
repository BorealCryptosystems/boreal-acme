// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BorealCryptosystems/boreal-acme/internal/account"
	"github.com/BorealCryptosystems/boreal-acme/internal/acme"
	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
)

func TestGenericDirectoryURLRequiresExactHTTPS(t *testing.T) {
	for _, valid := range []string{
		"https://ca.example/acme/%7Edirectory",
		"https://ca.example?tenant=%2Falpha",
		"https://ca.example/acme/../directory?tenant=%25",
	} {
		if !validGenericACMEDirectoryURL(valid) {
			t.Fatalf("valid exact directory rejected: %q", valid)
		}
	}
	for _, value := range []string{
		"https://user@ca.example/directory",
		"https://ca.example:bad/directory",
		"https://ca.example:/directory",
		"https://ca.example:65536/directory",
		"https://ca.example/directory#",
		"https://ca.example/directory?cursor=%0d%0a",
		"https://café.example/directory",
		"https://ca.example/directory\u202e",
	} {
		if validGenericACMEDirectoryURL(value) {
			t.Fatalf("unsafe directory URL accepted: %q", value)
		}
	}
}

func TestGenericACMEConfigIsSeparateAndOwnerOnly(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "generic.json")
	config := genericACMEConfig{
		DirectoryURL:   "https://ca.example/acme/directory",
		StateDirectory: filepath.Join(root, "generic-state"),
		Timeout:        "10s", Contacts: []string{"mailto:admin@example.org"},
	}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadGenericACMEConfig(path); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		strings.Replace(string(data), `"directoryURL"`, `"DirectoryURL"`, 1),
		strings.Replace(string(data), `"directoryURL"`, `"directoryURL":"https://other.example", "directoryURL"`, 1),
		strings.Replace(string(data), `"timeout":"10s"`, `"timeout":"0s"`, 1),
		strings.Replace(string(data), `"timeout":"10s"`, `"controlSocket":"/tmp/mtc.sock","timeout":"10s"`, 1),
		strings.Replace(string(data), `"timeout":"10s"`, `"clientKeyFile":"/tmp/key","timeout":"10s"`, 1),
		strings.Replace(string(data), `"mailto:admin@example.org"`, `"mailto:admin@example.org?subject=unsafe"`, 1),
		strings.Replace(string(data), `"timeout":"10s"`, `"allowedOrigins":["https://other.example/path"],"timeout":"10s"`, 1),
	} {
		if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadGenericACMEConfig(path); err == nil {
			t.Fatalf("unsafe generic account configuration accepted: %s", invalid)
		}
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadGenericACMEConfig(path); err == nil {
		t.Fatal("group-readable account configuration was accepted")
	}
}

func TestACMETermsURLAllowsExactHTTPSFragmentOnly(t *testing.T) {
	if !validACMETermsURL("") ||
		!validACMETermsURL("https://ca.example/terms?version=2#section") {
		t.Fatal("valid advertised terms URL rejected")
	}
	for _, value := range []string{
		"http://ca.example/terms", "https://%C3%A9.example/terms",
		"https://user@ca.example/terms", "https://ca.example/terms#%0d",
		"https://ca.example:/terms", "https://ca.example/terms\n",
	} {
		if validACMETermsURL(value) {
			t.Fatalf("unsafe terms URL accepted: %q", value)
		}
	}
}

func TestGenericACMEAccountCommandRejectsUnknownSyntax(t *testing.T) {
	for _, args := range [][]string{
		nil, {"issue"}, {"account"}, {"account", "key-change"},
		{"account", "register"}, {"account", "show", "--config=/missing", "extra"},
	} {
		var output bytes.Buffer
		if err := runGenericACME(context.Background(), args, &output); err == nil || output.Len() != 0 {
			t.Fatalf("unsafe generic ACME command accepted: %q", args)
		}
	}
}

func TestGenericACMEAccountCanceledBeforeStateOrNetwork(t *testing.T) {
	root := t.TempDir()
	stateRoot := filepath.Join(root, "account-state")
	configPath := filepath.Join(root, "generic.json")
	config := genericACMEConfig{
		DirectoryURL:   "https://ca.example/acme/directory",
		StateDirectory: stateRoot,
		Timeout:        "5s",
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var output bytes.Buffer
	err = runGenericACME(ctx, []string{
		"account", "register", "--config=" + configPath,
	}, &output)
	if !errors.Is(err, context.Canceled) || output.Len() != 0 {
		t.Fatalf("canceled operation returned %v, output %q", err, output.String())
	}
	if _, err := os.Stat(stateRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled operation touched state directory: %v", err)
	}
}

func TestGenericACMEContactComparisonIsOrderIndependent(t *testing.T) {
	if !sameGenericContacts([]string{"mailto:a@example.org", "mailto:b@example.org"},
		[]string{"mailto:b@example.org", "mailto:a@example.org"}) {
		t.Fatal("same contacts were treated as different")
	}
	if sameGenericContacts([]string{"mailto:a@example.org"},
		[]string{"mailto:b@example.org"}) {
		t.Fatal("different contacts were treated as equal")
	}
}

func TestGenericACMEProblemOutputIsAllowlisted(t *testing.T) {
	if visible := publicGenericAccountError(errGenericACMEConfig); !errors.Is(visible, errGenericACMEConfig) {
		t.Fatal("local ToS/EAB configuration refusal was described as uncertain mutation")
	}
	if visible := publicGenericAccountError(errGenericACMEDirectoryUnavailable); !errors.Is(visible, errGenericACMEDirectoryUnavailable) {
		t.Fatal("directory failure before mutation was described as account mutation")
	}
	problem := &ca.GenericACMEProblemError{
		Type:        "urn:ietf:params:acme:error:userActionRequired",
		HTTPStatus:  403,
		TermsURL:    "https://ca.example/terms",
		InstanceURL: "https://ca.example/action",
	}
	visible := publicGenericAccountError(problem)
	if !strings.Contains(visible.Error(), problem.TermsURL) ||
		!strings.Contains(visible.Error(), problem.InstanceURL) {
		t.Fatal("validated human action links were hidden")
	}
	if visible := publicGenericAccountError(errors.New("remote-secret-token")); strings.Contains(visible.Error(), "remote-secret-token") {
		t.Fatal("remote error leaked to user output")
	}
	if visible := publicGenericAccountError(context.DeadlineExceeded); visible != errGenericACMEInterrupted {
		t.Fatal("interrupted account request was not identified as uncertain")
	}
}

func TestGenericACMEAccountKeyAndIntentSurviveRestart(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	config := genericACMEConfig{DirectoryURL: "https://ca.example/directory"}
	store, err := genericstate.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	key, record, err := loadGenericAccount(store, config, true)
	if err != nil || key == nil || record.Phase != genericstate.Prepared {
		t.Fatal("account key and prepared intent were not created", err)
	}
	record.Phase = genericstate.CreationUncertain
	if err := store.SaveRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = genericstate.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	reopened, persisted, err := loadGenericAccount(store, config, false)
	if err != nil || reopened == nil || persisted.Phase != genericstate.CreationUncertain ||
		persisted.KeyDigest != record.KeyDigest {
		t.Fatal("uncertain creation was not retained across restart", err)
	}
	changed := config
	changed.DirectoryURL = "https://other.example/directory"
	if _, _, err := loadGenericAccount(store, changed, false); err == nil {
		t.Fatal("account key was rebound to another ACME directory")
	}
}

func TestGenericACMEAccountPhasesRefuseUncertainMutations(t *testing.T) {
	for _, sample := range []struct {
		operation string
		phase     genericstate.Phase
		allowed   bool
	}{
		{"register", genericstate.Prepared, true},
		{"register", genericstate.CreationUncertain, false},
		{"recover", genericstate.CreationUncertain, true},
		{"update", genericstate.Active, true},
		{"update", genericstate.UpdateUncertain, false},
		{"recover", genericstate.UpdateUncertain, true},
		{"deactivate", genericstate.DeactivationUncertain, false},
		{"recover", genericstate.DeactivationUncertain, true},
		{"recover", genericstate.Deactivated, false},
		{"recover", genericstate.Revoked, false},
	} {
		if got := genericACMEOperationAllowed(sample.operation, sample.phase); got != sample.allowed {
			t.Fatalf("operation %s in %s = %t, want %t", sample.operation, sample.phase, got, sample.allowed)
		}
	}
}

func TestGenericACMEInactiveStatusIsDurableWithoutFalseActiveState(t *testing.T) {
	for _, sample := range []struct {
		status acme.Status
		phase  genericstate.Phase
	}{
		{status: acme.StatusDeactivated, phase: genericstate.Deactivated},
		{status: acme.StatusRevoked, phase: genericstate.Revoked},
	} {
		t.Run(string(sample.status), func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			store, err := genericstate.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			record := genericstate.Record{
				FormatVersion: 1,
				DirectoryURL:  "https://ca.example/directory",
				KeyDigest:     genericstate.DigestKey([]byte("key")),
				AccountURL:    "https://ca.example/account/1",
				Phase:         genericstate.UpdateUncertain,
				Contacts:      []string{"mailto:admin@example.org"},
			}
			if err := store.SaveRecord(record); err != nil {
				t.Fatal(err)
			}
			if inactive, err := persistInactiveGenericAccount(store, &record,
				&acme.Account{Status: acme.StatusValid}); err != nil || inactive ||
				record.Phase != genericstate.UpdateUncertain {
				t.Fatal("valid response incorrectly settled uncertain update")
			}
			inactive, err := persistInactiveGenericAccount(store, &record,
				&acme.Account{Status: sample.status})
			if err != nil || !inactive || record.Phase != sample.phase || len(record.Contacts) != 0 {
				t.Fatalf("inactive transition = %#v, %t, %v", record, inactive, err)
			}
			persisted, err := store.ReadRecord()
			if err != nil || persisted.Phase != sample.phase || len(persisted.Contacts) != 0 {
				t.Fatalf("inactive state not durable: %#v, %v", persisted, err)
			}
		})
	}
}

func TestGenericACMEDeactivatedShowUsesOnlyVerifiedLocalState(t *testing.T) {
	root := t.TempDir()
	stateRoot := filepath.Join(root, "generic-state")
	if err := os.Mkdir(stateRoot, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := genericstate.Open(stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _, err := account.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	if err := store.CreateKey(encoded); err != nil {
		t.Fatal(err)
	}
	record := genericstate.Record{
		FormatVersion: 1, DirectoryURL: "https://unreachable.example/directory",
		KeyDigest:  genericstate.DigestKey(encoded),
		AccountURL: "https://unreachable.example/account/1",
		Phase:      genericstate.Deactivated,
	}
	if err := store.SaveRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	config := genericACMEConfig{
		DirectoryURL: record.DirectoryURL, StateDirectory: stateRoot,
		Timeout: "1s",
	}
	configPath := filepath.Join(root, "generic.json")
	configData, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, configData, 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runGenericACME(context.Background(), []string{
		"account", "show", "--config=" + configPath,
	}, &output); err != nil {
		t.Fatal(err)
	}
	var shown genericAccountOutput
	if json.Unmarshal(output.Bytes(), &shown) != nil || !shown.LocalOnly ||
		shown.LocalPhase != genericstate.Deactivated || shown.AccountURL != record.AccountURL {
		t.Fatal("local deactivation was shown as remote account status")
	}
	store, err = genericstate.Open(stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	record.Phase = genericstate.Revoked
	if err := store.SaveRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := runGenericACME(context.Background(), []string{
		"account", "show", "--config=" + configPath,
	}, &output); err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(output.Bytes(), &shown) != nil || !shown.LocalOnly ||
		shown.LocalPhase != genericstate.Revoked || shown.Status != string(acme.StatusRevoked) {
		t.Fatal("local revocation was shown as deactivation or a remote status")
	}
}
