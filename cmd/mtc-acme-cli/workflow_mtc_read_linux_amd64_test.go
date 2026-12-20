// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
)

func TestMTCReadOutcomeControlsWatcherWithoutLeakingURL(t *testing.T) {
	for _, sample := range []struct {
		err  error
		stop bool
	}{
		{&acmeflow.ReadHTTPError{StatusCode: 400}, true},
		{&acmeflow.ReadHTTPError{StatusCode: 408, Temporary: true}, false},
		{&acmeflow.ReadHTTPError{StatusCode: 429, Temporary: true, RetryAfter: time.Hour}, false},
		{&acmeflow.ReadHTTPError{StatusCode: 503, Temporary: true}, false},
		{acmeflow.ErrReadUncertain, true},
		{errMTCReadPermanent, true},
		{errRelativeInvalid, true},
		{errRelativeAmbiguous, true},
		{errCertificateWaitPersistence, true},
	} {
		if got := watchRequiresOperator(sample.err); got != sample.stop {
			t.Fatalf("watch stop for %v = %t, want %t", sample.err, got, sample.stop)
		}
		if diagnostic := retryCategory(sample.err); diagnostic == "" ||
			strings.Contains(diagnostic, "https://") ||
			strings.Contains(diagnostic, "secret=") {
			t.Fatalf("unsafe or empty read diagnostic: %q", diagnostic)
		}
	}
}

func TestRelativeReadPermanentDoesNotDiscardViableAlternative(t *testing.T) {
	for _, sample := range []struct {
		valid, permanent, pending, stop bool
	}{
		{permanent: true, stop: true},
		{permanent: true, pending: true},
		{permanent: true, valid: true},
		{pending: true},
	} {
		validCount := 0
		if sample.valid {
			validCount = 1
		}
		if got := relativeReadRequiresOperator(validCount, sample.permanent, sample.pending); got != sample.stop {
			t.Fatalf("relative read (%+v) stopped = %t", sample, got)
		}
	}
}
