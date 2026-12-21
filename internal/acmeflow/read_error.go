// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acmeflow

import (
	"context"
	"errors"
	"fmt"
	"time"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
)

// ErrReadUncertain means a signed POST-as-GET may have been attempted but no usable
// response was established. It never authorizes a new order or a retry loop.
var ErrReadUncertain = errors.New("MTC ACME read outcome is uncertain; operator action required")

// ReadHTTPError is the bounded, public classification of an authenticated
// MTC resource response. RetryAfter is a minimum delay, not an auto-retry
// authorization. The remote problem detail and resource URL are omitted.
type ReadHTTPError struct {
	StatusCode int
	Temporary  bool
	RetryAfter time.Duration
}

func (e *ReadHTTPError) Error() string {
	if e == nil {
		return "MTC ACME read response unavailable"
	}
	if e.Temporary && e.RetryAfter > 0 {
		return fmt.Sprintf("MTC ACME read HTTP %d; retry after at least %s",
			e.StatusCode, e.RetryAfter)
	}
	return fmt.Sprintf("MTC ACME read HTTP %d", e.StatusCode)
}

func classifyReadError(err error) error {
	if err == nil {
		return nil
	}
	var response *ca.MTCReadHTTPError
	if errors.As(err, &response) && response != nil {
		return &ReadHTTPError{
			StatusCode: response.StatusCode,
			Temporary:  response.Temporary,
			RetryAfter: response.RetryAfter,
		}
	}
	if errors.Is(err, context.Canceled) {
		return errors.Join(ErrReadUncertain, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.Join(ErrReadUncertain, context.DeadlineExceeded)
	}
	return ErrReadUncertain
}
