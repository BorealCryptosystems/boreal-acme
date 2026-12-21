// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acmeflow

import (
	"context"
	"errors"
	"testing"
	"time"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
)

func TestBundleFetchRefusesUnboundedOrForeignRequest(t *testing.T) {
	flow := Flow{DirectoryURL: directory, ACME: &ca.ACMEClient{}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, candidate := range []string{
		"https://other.example/acme/mtc/certificate/1",
		"http://mtc-demo.borealcryptosystems.com/acme/mtc/certificate/1",
		"https://mtc-demo.borealcryptosystems.com:444/certificate/1",
	} {
		if _, err := flow.FetchStandalone(ctx, candidate,
			1<<20); !errors.Is(err, ErrOrder) {
			t.Fatalf("foreign primary URL accepted: %v", err)
		}
		if _, err := flow.FetchRelativeOnce(ctx, candidate,
			1<<20); !errors.Is(err, ErrOrder) {
			t.Fatalf("foreign alternate URL accepted: %v", err)
		}
	}
	if !sameDirectoryPath(directory,
		"https://mtc-demo.borealcryptosystems.com/acme/other/certificate/1") {
		t.Fatal("valid same-origin resource path refused")
	}
	if _, err := flow.FetchStandalone(ctx,
		"https://mtc-demo.borealcryptosystems.com/acme/mtc/certificate/1",
		1<<20+1); !errors.Is(err, ErrOrder) {
		t.Fatalf("oversized certificate limit accepted: %v", err)
	}
}

func TestCertificateReadsRefuseDirectoryEndpointBeforeJWS(t *testing.T) {
	const directoryURL = "https://ca.example/directory?tenant=%2Fone"
	flow := Flow{
		DirectoryURL: directoryURL,
		ACME:         &ca.ACMEClient{},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := flow.FetchStandalone(ctx, directoryURL, 1<<20); !errors.Is(err, ErrOrder) {
		t.Fatalf("standalone read accepted directory endpoint: %v", err)
	}
	if _, err := flow.FetchRelativeOnce(ctx, directoryURL, 1<<20); !errors.Is(err, ErrOrder) {
		t.Fatalf("relative read accepted directory endpoint: %v", err)
	}
}

func TestPollingHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := wait(ctx, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled poll continued: %v", err)
	}
}

func TestMissingRetryAfterUsesBoundedConfiguredPoll(t *testing.T) {
	for _, advertised := range []time.Duration{0, -time.Second} {
		if delay, ok := bundlePollDelay(advertised, 3*time.Second); !ok ||
			delay != 3*time.Second {
			t.Fatalf("unbounded or missing Retry-After selected: %v %v", delay, ok)
		}
	}
	if delay, ok := bundlePollDelay(5*time.Second, 3*time.Second); !ok ||
		delay != 5*time.Second {
		t.Fatalf("valid Retry-After lost: %v %v", delay, ok)
	}
	if delay, ok := bundlePollDelay(2*time.Hour, 3*time.Second); !ok ||
		delay != 2*time.Hour {
		t.Fatalf("long server Retry-After shortened: %v %v", delay, ok)
	}
	if _, ok := bundlePollDelay(0, 0); ok {
		t.Fatal("missing poll bound accepted")
	}
}

func TestPending202PropagatesPersistenceFailureBeforeRetry(t *testing.T) {
	storageFailure := errors.New("storage unavailable")
	var calls int
	flow := Flow{PollInterval: 2 * time.Second}
	flow.OnCertificatePending = func(url string, retry time.Duration) error {
		calls++
		if url != "https://ca.example/cert/one" || retry != 30*time.Second {
			t.Fatalf("202 wait was changed: %q %s", url, retry)
		}
		return storageFailure
	}
	if err := flow.recordPendingCertificate("https://ca.example/cert/one",
		30*time.Second); !errors.Is(err, storageFailure) || calls != 1 {
		t.Fatalf("202 persistence failure became pending success: %v (%d calls)", err, calls)
	}
	flow.OnCertificatePending = func(string, time.Duration) error { return nil }
	if err := flow.recordPendingCertificate("https://ca.example/cert/one", 0); !errors.Is(err, ErrCertificatePending) {
		t.Fatalf("persisted 202 was not pending: %v", err)
	}
}
