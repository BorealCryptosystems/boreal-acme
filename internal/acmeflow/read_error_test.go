// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acmeflow

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
)

func TestMTCReadErrorClassifiesHTTPWithoutRemoteDetail(t *testing.T) {
	for _, sample := range []struct {
		status    int
		temporary bool
		retry     time.Duration
	}{
		{400, false, 0},
		{408, true, 0},
		{429, true, time.Hour},
		{503, true, 2 * time.Minute},
	} {
		err := classifyReadError(&ca.MTCReadHTTPError{
			StatusCode: sample.status, Temporary: sample.temporary,
			RetryAfter: sample.retry,
		})
		var read *ReadHTTPError
		if !errors.As(err, &read) || read.StatusCode != sample.status ||
			read.Temporary != sample.temporary || read.RetryAfter != sample.retry {
			t.Fatalf("HTTP %d classified incorrectly: %v", sample.status, err)
		}
		if !strings.Contains(err.Error(), "HTTP") || strings.Contains(err.Error(), "https://") {
			t.Fatal("read error exposed an URL or hid status")
		}
	}
}

func TestMTCReadTransportAndCancellationRemainUncertain(t *testing.T) {
	for _, source := range []error{
		&ca.ACMEMutationOutcomeUncertainError{},
		errors.New("https://ca.example/order?secret=opaque"),
		context.Canceled,
		context.DeadlineExceeded,
	} {
		err := classifyReadError(source)
		if !errors.Is(err, ErrReadUncertain) ||
			strings.Contains(err.Error(), "secret=opaque") {
			t.Fatalf("read outcome leaked or was retried: %v", err)
		}
		if errors.Is(source, context.Canceled) && !errors.Is(err, context.Canceled) {
			t.Fatal("read cancellation was lost")
		}
		if errors.Is(source, context.DeadlineExceeded) &&
			!errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("read deadline was lost")
		}
	}
}

func TestCancelledOrderFlowRetainsCauseBeforeNetwork(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	flow := Flow{}
	if _, _, err := flow.CreateAndFinalize(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("creation preflight lost cancellation: %v", err)
	}
	if _, err := flow.ResumeAndFinalize(ctx, nil, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("order read preflight lost cancellation: %v", err)
	}
}
