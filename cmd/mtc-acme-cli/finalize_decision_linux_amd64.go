// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/x509"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

// prepareFinalize permits one first POST after persisting intent. A repeated
// POST requires a current ready order and explicit confirmation against the
// unchanged account, URL and CSR artifact.
func prepareFinalize(store *state.Store, confirm bool, accountURL, orderURL,
	endpoint, csrArtifact string, expectedCSR []byte,
	request *x509.CertificateRequest,
) error {
	if store == nil || request == nil || !bytes.Equal(request.Raw, expectedCSR) {
		return acmeflow.ErrFinalizeUncertain
	}
	current, exists, err := store.LoadFinalize()
	if err != nil {
		return err
	}
	if exists {
		if !confirm || current.OrderURL != orderURL ||
			current.FinalizeURL != endpoint || current.AccountURL != accountURL ||
			current.CSRArtifact != csrArtifact || current.Attempts == 0 ||
			current.Attempts >= state.MaxFinalizeAttempts {
			return acmeflow.ErrFinalizeUncertain
		}
		if err := store.ReserveFinalizeRetry(current); err != nil {
			return acmeflow.ErrFinalizeUncertain
		}
		return nil
	}
	if confirm {
		return acmeflow.ErrFinalizeUncertain
	}
	return store.SaveFinalize(state.FinalizeIntent{
		FormatVersion: state.FormatVersion,
		AccountURL:    accountURL,
		OrderURL:      orderURL,
		FinalizeURL:   endpoint,
		CSRArtifact:   csrArtifact,
		Attempts:      1,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
	})
}
