// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"strings"
	"time"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

func runConfigured(ctx context.Context, args []string, output io.Writer) error {
	if ctx == nil || output == nil || len(args) == 0 {
		return errConfig
	}
	command := args[0]
	if !validMTCCommand(command) || command == "status" || command == "bootstrap-trust" {
		return errConfig
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var path string
	var confirmFinalize bool
	flags.StringVar(&path, "config", "", "owner-only CLI configuration")
	flags.BoolVar(&confirmFinalize, "confirm-finalize", false,
		"confirm one retry of the recorded finalize request")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || path == "" {
		return errConfig
	}
	if confirmFinalize && command != "resume" {
		return errConfig
	}
	config, limits, err := loadConfig(path)
	if err != nil {
		return err
	}
	if command == "watch-relative" {
		return watchRelative(ctx, config, limits, output)
	}
	operation, cancel := context.WithTimeout(ctx, limits.operation)
	defer cancel()
	w, err := openWorkflow(config, limits)
	if err != nil {
		return err
	}
	defer w.close()
	if command == "order" {
		status, err := localMTCOrderStatus(w.state)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(status)
	}
	if command == "renew-due" {
		return w.renewDue(operation, output)
	}
	if command == "renewal-info" {
		info, err := w.renewalInfo(operation)
		if err != nil {
			return err
		}
		return writeRenewalInfo(output, info)
	}
	if command == "issue" || command == "renew" || command == "rekey" {
		receipt, err := w.issue(operation, command, false)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(receipt)
	}
	if command == "resume" {
		pending, exists, err := w.state.LoadPending()
		if err != nil || !exists {
			if _, uncertain, loadErr := w.state.LoadCreation(); loadErr == nil && uncertain {
				return acmeflow.ErrOrderCreationUncertain
			}
			return errWorkflow
		}
		_, marked, err := w.state.LoadFinalize()
		if err != nil {
			return err
		}
		if confirmFinalize && !marked {
			return errWorkflow
		}
		receipt, err := w.issue(operation, pending.Operation, confirmFinalize)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(receipt)
	}
	if command == "export-trust" {
		value, err := w.exportTrust(operation)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(value)
	}
	receipt, retry, err := w.syncRelative(operation)
	if err != nil {
		return err
	}
	status, ok := relativeOutputStatus(receipt, retry)
	if !ok {
		return errWorkflow
	}
	return json.NewEncoder(output).Encode(struct {
		Status  string `json:"status"`
		Receipt any    `json:"receipt"`
		Retry   string `json:"retryAfter,omitempty"`
	}{Status: status, Receipt: receipt, Retry: retryText(retry)})
}

func relativeOutputStatus(receipt state.Receipt, retry time.Duration) (string, bool) {
	if retry > 0 && receipt.Stage == state.Standalone {
		return "pending", true
	}
	if retry == 0 && receipt.Stage == state.Relative {
		return "attached", true
	}
	return "", false
}

func writeRenewalInfo(output io.Writer, info *ca.ACMERenewalInfo) error {
	if output == nil || info == nil {
		return errConfig
	}
	return json.NewEncoder(output).Encode(struct {
		SuggestedWindow any    `json:"suggestedWindow"`
		RetryAfter      string `json:"retryAfter"`
		ExplanationURL  string `json:"explanationURL,omitempty"`
	}{
		SuggestedWindow: info.SuggestedWindow,
		RetryAfter:      retryText(info.RetryAfter),
		ExplanationURL:  info.ExplanationURL,
	})
}

// watchRelative retries in separate state-lock sessions. The CLI can still
// issue a new order while this supervised watcher sleeps. A pending 202
// response controls the next attempt. Permanent or uncertain ACME reads,
// invalid accounts and operator-required waits stop the supervised loop.
func watchRelative(ctx context.Context, config config, limits durations,
	output io.Writer,
) error {
	var lastError, lastGeneration string
	for ctx.Err() == nil {
		operation, cancel := context.WithTimeout(ctx, limits.operation)
		w, err := openWorkflow(config, limits)
		var retry time.Duration
		if err == nil {
			var receipt state.Receipt
			receipt, retry, err = w.syncRelative(operation)
			if err == nil && watchShouldEmit(receipt, retry) &&
				receipt.ServerGeneration != lastGeneration {
				err = json.NewEncoder(output).Encode(receipt)
				lastGeneration = receipt.ServerGeneration
			}
			err = errors.Join(err, w.close())
		}
		cancel()
		category := retryCategory(err)
		if watchRequiresOperator(err) {
			log.Printf("MTC relative synchronization stopped: %s", category)
			return nil
		}
		if err != nil && ctx.Err() == nil && category != lastError {
			log.Printf("MTC relative synchronization: %s", category)
			lastError = category
		} else if err == nil {
			lastError = ""
		}
		if retry == 0 {
			retry = limits.retry
		}
		timer := time.NewTimer(retry)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil
		case <-timer.C:
		}
	}
	return nil
}

func watchRequiresOperator(err error) bool {
	var read *acmeflow.ReadHTTPError
	if errors.As(err, &read) && read != nil && !read.Temporary {
		return true
	}
	return errors.Is(err, errRelativeWaitPersistence) ||
		errors.Is(err, errRetryAfterLimit) ||
		errors.Is(err, errMTCAccount) ||
		errors.Is(err, errMTCLocalTLSRoot) ||
		errors.Is(err, errCertificateWaitPersistence) ||
		errors.Is(err, errMTCReadPermanent) ||
		errors.Is(err, errRelativeInvalid) ||
		errors.Is(err, errRelativeAmbiguous) ||
		errors.Is(err, acmeflow.ErrReadUncertain)
}

func watchShouldEmit(receipt state.Receipt, retry time.Duration) bool {
	return retry == 0 && receipt.Stage == state.Relative
}

func retryCategory(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, acmeflow.ErrReadUncertain) ||
		errors.Is(err, errMTCReadPermanent) {
		return "MTC ACME resource read requires operator action"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "operation deadline exceeded; retrying"
	}
	if errors.Is(err, errNoRelativeAlternative) {
		return "no relative alternative advertised; retrying"
	}
	if errors.Is(err, errRelativeUnavailable) {
		return "relative alternative unavailable; retrying"
	}
	if errors.Is(err, errRelativeInvalid) || errors.Is(err, errRelativeAmbiguous) {
		return "relative alternative invalid or ambiguous; operator action required"
	}
	if errors.Is(err, errRelativeWaitPersistence) {
		return "Retry-After persistence failed; operator action required"
	}
	if errors.Is(err, errRetryAfterLimit) {
		return "Retry-After exceeds configured automatic wait; operator action required at stored time"
	}
	if errors.Is(err, errCertificateWaitPersistence) {
		return "certificate read wait was not persisted; operator action required"
	}
	var read *acmeflow.ReadHTTPError
	if errors.As(err, &read) && read != nil {
		if read.Temporary {
			return "MTC ACME resource temporarily unavailable; retry after stored time"
		}
		return "MTC ACME resource refused; operator action required"
	}
	if errors.Is(err, errMTCAccount) {
		return "MTC account absent, uncertain or inconsistent; operator action required"
	}
	if errors.Is(err, errMTCLocalTLSRoot) {
		return "MTC ACME TLS root unavailable or invalid; operator action required"
	}
	if errors.Is(err, errMTCAccountUnavailable) {
		return "MTC ACME account lookup unavailable; retrying"
	}
	if errors.Is(err, acmeflow.ErrCertificatePending) {
		return "standalone certificate pending; retry after the stored time"
	}
	if errors.Is(err, errWorkflow) {
		return "local state, policy or server acknowledgment inconsistent; retrying"
	}
	message := err.Error()
	if strings.Contains(message, "ACME") {
		return "ACME unavailable or rejected; retrying"
	}
	return "public distribution, verification or local control unavailable; retrying"
}

func retryText(duration time.Duration) string {
	if duration == 0 {
		return ""
	}
	return duration.String()
}
