// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"testing"
	"time"
)

func TestObserveRetryWaitPreservesDateAndOperatorLimit(t *testing.T) {
	date := time.Now().UTC().Add(3 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	status, err := ObserveRetryWait(date, true)
	if err != nil || !status.Pending || !status.RequiresOperator ||
		status.NotBefore != date || status.Remaining < 2*time.Hour {
		t.Fatalf("future operator wait lost: %#v, %v", status, err)
	}
	expired := time.Now().UTC().Add(-time.Minute).Truncate(time.Second).Format(time.RFC3339)
	status, err = ObserveRetryWait(expired, true)
	if err != nil || status.Pending || status.NotBefore != expired {
		t.Fatalf("expired wait remained pending: %#v, %v", status, err)
	}
	if _, err := ObserveRetryWait("not-a-date", false); !errors.Is(err, ErrState) {
		t.Fatalf("malformed wait accepted: %v", err)
	}
}
