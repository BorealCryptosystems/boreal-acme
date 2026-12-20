// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import "time"

// RetryWaitStatus is a local scheduling observation, not a remote ACME status.
type RetryWaitStatus struct {
	NotBefore        string
	Remaining        time.Duration
	Pending          bool
	RequiresOperator bool
}

func ObserveRetryWait(notBefore string, requiresOperator bool) (RetryWaitStatus, error) {
	deadline, err := time.Parse(time.RFC3339, notBefore)
	if err != nil || deadline.UTC().Format(time.RFC3339) != notBefore {
		return RetryWaitStatus{}, ErrState
	}
	remaining := time.Until(deadline)
	return RetryWaitStatus{
		NotBefore:        notBefore,
		Remaining:        remaining,
		Pending:          remaining > 0,
		RequiresOperator: requiresOperator,
	}, nil
}
