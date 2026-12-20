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
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

func mtcAccountFixture(t *testing.T) (config, string) {
	t.Helper()
	root := t.TempDir()
	config := sampleConfig(root)
	if err := os.Mkdir(config.StateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "config.json")
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	return config, path
}

func TestMTCAccountRoutingRefusesMissingAccount(t *testing.T) {
	_, path := mtcAccountFixture(t)
	var output bytes.Buffer
	if err := runCLI(context.Background(), []string{
		"mtc", "account", "recover", "--config=" + path,
	}, &output); !errors.Is(err, errMTCAccount) || output.Len() != 0 {
		t.Fatalf("missing account accepted: %v, %q", err, output.String())
	}
}

func TestMTCAccountRoutingRefusesGenericProfileStore(t *testing.T) {
	config, path := mtcAccountFixture(t)
	store, err := state.Open(config.StateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	accountPath, err := store.AccountDirectory(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	other, err := genericstate.Open(accountPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runCLI(context.Background(), []string{
		"mtc", "account", "recover", "--config=" + path,
	}, &output); !errors.Is(err, errGenericACMEAccount) || output.Len() != 0 {
		t.Fatalf("generic account profile opened as MTC: %v, %q", err, output.String())
	}
}

func TestMTCAccountRegisterPreparesDistinctDurableKeyBeforeNetwork(t *testing.T) {
	config, path := mtcAccountFixture(t)
	var output bytes.Buffer
	if err := runCLI(context.Background(), []string{
		"mtc", "account", "register", "--config=" + path,
	}, &output); !errors.Is(err, errGenericACMEConfig) || output.Len() != 0 {
		t.Fatalf("missing CA root reported registration: %v, %q", err, output.String())
	}
	accountStore, err := genericstate.OpenMTCAccount(
		filepath.Join(config.StateDirectory, "account"))
	if err != nil {
		t.Fatal(err)
	}
	defer accountStore.Close()
	key, err := accountStore.ReadKey()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	record, err := accountStore.ReadRecord()
	if err != nil || record.Phase != genericstate.Prepared ||
		record.KeyDigest != genericstate.DigestKey(key) ||
		record.DirectoryURL != config.DirectoryURL {
		t.Fatalf("registration intent was not durable: %#v, %v", record, err)
	}
	if _, err := genericstate.Open(config.StateDirectory); !errors.Is(err, genericstate.ErrState) {
		t.Fatalf("MTC root opened as generic account: %v", err)
	}
}

func TestMTCIssuanceAccountPreflightRejectsWrongStateBeforeNetwork(t *testing.T) {
	config, _ := mtcAccountFixture(t)
	store, err := state.Open(config.StateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	w := &workflow{state: store, config: config}
	if err := w.connectAccount(context.Background(), nil, nil); !errors.Is(err, errMTCAccount) {
		t.Fatalf("issue without active account was not rejected: %v", err)
	}
	path, err := store.AccountDirectory(true)
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := genericstate.OpenMTCAccount(path)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _, err := account.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	if err := accounts.CreateKey(encoded); err != nil {
		t.Fatal(err)
	}
	record := genericstate.Record{
		FormatVersion: 1, DirectoryURL: config.DirectoryURL,
		KeyDigest:  genericstate.DigestKey(encoded),
		AccountURL: "https://ca.example/account/one",
		Phase:      genericstate.Active,
	}
	if err := validateMTCAccountPreflight(config, encoded, record, nil, nil); err != nil {
		t.Fatalf("valid local account failed before network: %v", err)
	}
	if err := accounts.SaveRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := accounts.Close(); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		record genericstate.Record
	}{
		{"foreign account", func() genericstate.Record {
			copy := record
			copy.AccountURL = "https://foreign.example/account/one"
			return copy
		}()},
		{"wrong directory", func() genericstate.Record {
			copy := record
			copy.DirectoryURL = "https://other.example/directory"
			return copy
		}()},
		{"wrong key digest", func() genericstate.Record { copy := record; copy.KeyDigest = strings.Repeat("f", 64); return copy }()},
		{"uncertain account", func() genericstate.Record {
			copy := record
			copy.Phase = genericstate.CreationUncertain
			copy.AccountURL = ""
			return copy
		}()},
		{"deactivated account", func() genericstate.Record {
			copy := record
			copy.Phase = genericstate.Deactivated
			return copy
		}()},
		{"revoked account", func() genericstate.Record {
			copy := record
			copy.Phase = genericstate.Revoked
			return copy
		}()},
		{"update uncertain", func() genericstate.Record {
			copy := record
			copy.Phase = genericstate.UpdateUncertain
			return copy
		}()},
		{"deactivation uncertain", func() genericstate.Record {
			copy := record
			copy.Phase = genericstate.DeactivationUncertain
			return copy
		}()},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateMTCAccountPreflight(config, encoded, test.record,
				nil, nil); !errors.Is(err, errMTCAccount) {
				t.Fatalf("bad local account passed preflight: %v", err)
			}
			accountStore, err := genericstate.OpenMTCAccount(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := accountStore.SaveRecord(test.record); err != nil {
				t.Fatal(err)
			}
			if err := accountStore.Close(); err != nil {
				t.Fatal(err)
			}
			if err := w.connectAccount(context.Background(), nil, nil); !errors.Is(err, errMTCAccount) {
				t.Fatalf("bad account reached network: %v", err)
			}
		})
	}
	accountStore, err := genericstate.OpenMTCAccount(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := accountStore.SaveRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := accountStore.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.connectAccount(context.Background(), &state.PendingOrder{
		DirectoryURL: config.DirectoryURL,
		AccountURL:   "https://ca.example/account/other",
	}, nil); !errors.Is(err, errMTCAccount) {
		t.Fatalf("order from another account reached network: %v", err)
	}
	if err := validateMTCAccountPreflight(config, encoded, record,
		&state.PendingOrder{DirectoryURL: config.DirectoryURL,
			AccountURL: "https://ca.example/account/other"}, nil); !errors.Is(err, errMTCAccount) {
		t.Fatalf("order from another account passed local preflight: %v", err)
	}
}
