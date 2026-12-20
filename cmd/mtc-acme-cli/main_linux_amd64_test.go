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
)

func TestStatusArgumentsRejectIncompleteConfiguration(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"issue"},
		{"status"},
		{"status", "--control-socket", "/run/mtc/control.sock"},
		{"status", "--timeout", "1s"},
		{"status", "--control-socket", "/run/mtc/control.sock", "--timeout", "0s"},
		{"status", "--control-socket", "/run/mtc/control.sock", "--timeout", "1s", "unexpected"},
	} {
		if _, err := parseOptions(args); err == nil {
			t.Fatalf("invalid arguments accepted: %q", args)
		}
	}
	var output bytes.Buffer
	if err := run(context.Background(), []string{
		"status", "--control-socket", "/missing/control.sock", "--timeout", "1s",
	}, &output); err == nil || output.Len() != 0 {
		t.Fatal("missing server reported success")
	}
}

func TestCLINamespacesRejectLegacyCommands(t *testing.T) {
	for _, command := range []string{
		"status", "bootstrap-trust", "issue", "renew", "rekey",
		"sync-relative", "watch-relative", "renewal-info", "export-trust", "resume",
		"order",
	} {
		var output bytes.Buffer
		err := runCLI(context.Background(), []string{
			command, "--config=/no-such-file",
		}, &output)
		if !errors.Is(err, errCLIUsage) || output.Len() != 0 {
			t.Fatalf("legacy command %q accepted or wrote output: %v", command, err)
		}
	}
	for _, args := range [][]string{
		nil,
		{"mtc"},
		{"acme"},
		{"unknown", "status"},
		{"mtc", "acme", "account", "show"},
		{"acme", "issue", "--config=/no-such-file"},
	} {
		var output bytes.Buffer
		if err := runCLI(context.Background(), args, &output); err == nil || output.Len() != 0 {
			t.Fatalf("invalid namespace %q accepted", args)
		}
	}
}

func TestCLINamespacedCommandsAndHelp(t *testing.T) {
	for _, args := range [][]string{
		{"--help"}, {"mtc", "--help"}, {"acme", "--help"},
		{"mtc", "issue", "--help"}, {"acme", "account", "--help"},
		{"mtc", "resume", "--help"}, {"mtc", "account", "--help"},
	} {
		var output bytes.Buffer
		if err := runCLI(context.Background(), args, &output); err != nil ||
			!strings.Contains(output.String(), "mtc-acme-cli acme <command> [--mtc]") {
			t.Fatalf("help %q = %q, %v", args, output.String(), err)
		}
	}
	for _, sample := range []struct {
		args []string
	}{
		{args: []string{"mtc", "status", "--control-socket=/missing/control.sock", "--timeout=1s"}},
		{args: []string{"mtc", "bootstrap-trust", "--config=/no-such-file"}},
		{args: []string{"mtc", "issue", "--config=/no-such-file"}},
		{args: []string{"acme", "account", "show", "--config=/no-such-file"}},
		{args: []string{"mtc", "account", "show", "--config=/no-such-file"}},
	} {
		var output bytes.Buffer
		err := runCLI(context.Background(), sample.args, &output)
		if err == nil || errors.Is(err, errCLIUsage) || output.Len() != 0 {
			t.Fatalf("namespaced command %q was not dispatched: %v", sample.args, err)
		}
	}
}

func TestFinalizeRetryRequiresExplicitResumeConfirmation(t *testing.T) {
	root := t.TempDir()
	encoded, err := json.Marshal(sampleConfig(root))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "config.json")
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadConfig(path); err != nil {
		t.Fatalf("test fixture is not a valid config: %v", err)
	}
	for _, args := range [][]string{
		{"mtc", "issue", "--config=" + path, "--confirm-finalize"},
		{"mtc", "renew", "--config=" + path, "--confirm-finalize"},
	} {
		var output bytes.Buffer
		if err := runCLI(context.Background(), args, &output); !errors.Is(err, errConfig) || output.Len() != 0 {
			t.Fatalf("unsafe finalize command accepted: %q: %v", args, err)
		}
	}
}

func TestWatchUnitUsesMTCNamespace(t *testing.T) {
	data, err := os.ReadFile("../../packaging/systemd/mtc-acme-cli-watch.service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data),
		"ExecStart=/usr/local/bin/mtc-acme-cli mtc watch-relative ") ||
		strings.Contains(string(data),
			"ExecStart=/usr/local/bin/mtc-acme-cli watch-relative ") {
		t.Fatal("watcher unit uses an implicit or unknown command profile")
	}
}
