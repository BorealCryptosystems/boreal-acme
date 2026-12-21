// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// mtc-acme-cli exposes MTC and generic profiles over RFC 8555 ACME.
// Generic ACME operations use a separate state profile.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/control"
)

type options struct {
	command       string
	controlSocket string
	timeout       time.Duration
}

var errCLIUsage = errors.New("expected the mtc or acme subcommand")

const cliUsage = "Usage: mtc-acme-cli acme <command> [--mtc] [options]\n" +
	"       mtc-acme-cli mtc <command> [options] (local MTC installer)\n" +
	"  mtc  status, bootstrap-trust, update-trust, issue, renew, rekey, sync-relative,\n" +
	"       watch-relative, renewal-info, renew-due, export-trust, order, resume, revoke;\n" +
	"       account register, recover, show, update, deactivate\n" +
	"  acme issue, renew, rekey, renewal-info, order, resume, revoke;\n" +
	"       order list|remote-list|show; --mtc also order relative;\n" +
	"       authorization, challenge; --mtc bootstrap-trust, update-trust;\n" +
	"       account register, recover, show, update,\n" +
	"       deactivate, key-change\n" +
	"  --mtc selects the separate MTC client state and public trust policy\n"

func runCLI(ctx context.Context, args []string, output io.Writer) error {
	if ctx == nil || output == nil {
		return errCLIUsage
	}
	if len(args) == 1 && (args[0] == "help" || args[0] == "--help") {
		_, err := io.WriteString(output, cliUsage)
		return err
	}
	if len(args) < 2 {
		return errCLIUsage
	}
	if (args[1] == "help" || args[1] == "--help") && len(args) == 2 {
		switch args[0] {
		case "mtc", "acme":
			_, err := io.WriteString(output, cliUsage)
			return err
		}
	}
	switch args[0] {
	case "mtc":
		command := args[1]
		if command == "revoke" {
			return runMTCRevoke(ctx, args[1:], output)
		}
		if command == "account" {
			if len(args) == 3 && args[2] == "--help" {
				_, err := io.WriteString(output, cliUsage)
				return err
			}
			return runMTCAccount(ctx, args[1:], output)
		}
		if len(args) == 3 && args[2] == "--help" && validMTCCommand(command) {
			_, err := io.WriteString(output, cliUsage)
			return err
		}
		switch command {
		case "status":
			return run(ctx, args[1:], output)
		case "bootstrap-trust":
			return bootstrapTrust(args[2:])
		case "update-trust":
			return updateLocalTrust(ctx, args[2:])
		default:
			if !validMTCCommand(command) {
				return errCLIUsage
			}
			return runConfigured(ctx, args[1:], output)
		}
	case "acme":
		var mtcProfile bool
		var err error
		args, mtcProfile, err = extractACMEMTCProfile(args)
		if err != nil || len(args) < 2 {
			return errCLIUsage
		}
		if mtcProfile {
			switch args[1] {
			case "bootstrap-trust":
				return bootstrapMTCClientTrust(args[2:])
			case "update-trust":
				return updateMTCClientTrust(args[2:])
			case "issue", "renew", "rekey", "renewal-info", "order", "resume":
				return runProfileACMEOrder(ctx, args[1:], output, true)
			case "revoke":
				return runProfileACMERevoke(ctx, args[1:], output, true)
			case "account":
				return runProfileACMEAccount(ctx, args[1:], output, true)
			case "authorization":
				return runProfileACMEAuthorization(ctx, args[1:], output, true)
			case "challenge":
				return runProfileACMEChallenge(ctx, args[1:], output, true)
			default:
				return errCLIUsage
			}
		}
		if len(args) == 3 && args[1] == "account" && args[2] == "--help" {
			_, err := io.WriteString(output, cliUsage)
			return err
		}
		if args[1] == "revoke" {
			return runGenericACMERevoke(ctx, args[1:], output)
		}
		if args[1] == "authorization" {
			return runGenericACMEAuthorization(ctx, args[1:], output)
		}
		if args[1] == "challenge" {
			return runGenericACMEChallenge(ctx, args[1:], output)
		}
		if args[1] == "issue" || args[1] == "renew" || args[1] == "rekey" ||
			args[1] == "renewal-info" ||
			args[1] == "order" || args[1] == "resume" {
			return runGenericACMEOrder(ctx, args[1:], output)
		}
		return runGenericACME(ctx, args[1:], output)
	default:
		return errCLIUsage
	}
}

// extractACMEMTCProfile selects the state profile before any command parser
// opens a configuration or writes an intent. The marker is a complete argument,
// never a substring of an untrusted path or resource URL.
func extractACMEMTCProfile(args []string) ([]string, bool, error) {
	if len(args) < 2 || args[0] != "acme" {
		return nil, false, errCLIUsage
	}
	selected := false
	filtered := make([]string, 0, len(args))
	filtered = append(filtered, args[0])
	for _, argument := range args[1:] {
		if argument == "--mtc" || argument == "-mtc" {
			if selected {
				return nil, false, errCLIUsage
			}
			selected = true
			continue
		}
		filtered = append(filtered, argument)
	}
	if len(filtered) < 2 {
		return nil, false, errCLIUsage
	}
	return filtered, selected, nil
}

func validMTCCommand(command string) bool {
	switch command {
	case "status", "bootstrap-trust", "update-trust", "issue", "renew", "rekey", "order", "resume",
		"sync-relative", "watch-relative", "renewal-info", "renew-due", "export-trust":
		return true
	default:
		return false
	}
}

func parseOptions(args []string) (options, error) {
	if len(args) == 0 || args[0] != "status" {
		return options{}, errors.New("expected the status command")
	}
	flags := flag.NewFlagSet("status", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var config options
	config.command = args[0]
	flags.StringVar(&config.controlSocket, "control-socket", "", "absolute server Unix socket")
	flags.DurationVar(&config.timeout, "timeout", 0, "maximum local operation duration")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 ||
		config.controlSocket == "" || config.timeout <= 0 {
		return options{}, errors.New("status requires --control-socket and positive --timeout")
	}
	return config, nil
}

func run(ctx context.Context, args []string, output io.Writer) error {
	config, err := parseOptions(args)
	if err != nil || ctx == nil || output == nil {
		return errors.New("invalid MTC CLI status configuration")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	request := control.Request{
		Version:     control.Version,
		OperationID: base64.RawURLEncoding.EncodeToString(nonce[:]),
		Operation:   config.command,
	}
	response, err := (control.Client{
		SocketPath: config.controlSocket,
		Timeout:    config.timeout,
	}).Do(ctx, request)
	if err != nil {
		return err
	}
	if response.Code != "ok" && response.Code != "unconfigured" {
		return fmt.Errorf("MTC server status: %s", response.Code)
	}
	return json.NewEncoder(output).Encode(response)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt,
		syscall.SIGTERM)
	defer stop()
	err := runCLI(ctx, os.Args[1:], os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mtc-acme-cli:", err)
		os.Exit(1)
	}
}
