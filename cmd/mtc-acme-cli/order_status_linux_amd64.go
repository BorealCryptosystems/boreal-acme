// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/x509"
	"encoding/pem"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

// mtcOrderStatus is local evidence for an operator. It does not assert the
// current status of the remote ACME order.
type mtcOrderStatus struct {
	Phase                      string `json:"phase"`
	OrderURL                   string `json:"orderURL,omitempty"`
	AccountURL                 string `json:"accountURL,omitempty"`
	MarkedAt                   string `json:"markedAt,omitempty"`
	ActiveCertificateExpiresAt string `json:"activeCertificateExpiresAt,omitempty"`
	CertificateRetryNotBefore  string `json:"certificateRetryNotBefore,omitempty"`
	RelativeRetryNotBefore     string `json:"relativeRetryNotBefore,omitempty"`
	RequiresOperatorAction     bool   `json:"requiresOperatorAction,omitempty"`
	LocalOnly                  bool   `json:"localOnly"`
}

func localMTCOrderStatus(store *state.Store) (mtcOrderStatus, error) {
	if store == nil {
		return mtcOrderStatus{}, errWorkflow
	}
	creation, hasCreation, err := store.LoadCreation()
	if err != nil {
		return mtcOrderStatus{}, err
	}
	pending, hasPending, err := store.LoadPending()
	if err != nil {
		return mtcOrderStatus{}, err
	}
	finalize, hasFinalize, err := store.LoadFinalize()
	if err != nil {
		return mtcOrderStatus{}, err
	}
	active, hasActive, err := store.LoadActive()
	if err != nil {
		return mtcOrderStatus{}, err
	}
	result := mtcOrderStatus{Phase: "none", LocalOnly: true}
	if hasActive {
		expiry, err := localCertificateExpiry(store, active.PrimaryArtifact)
		if err != nil {
			return mtcOrderStatus{}, err
		}
		result.ActiveCertificateExpiresAt = expiry
		result.Phase = "active"
		result.OrderURL = active.OrderURL
		result.AccountURL = active.AccountURL
	}
	if hasPending {
		result.Phase = "known-pending"
		result.OrderURL = pending.OrderURL
		result.AccountURL = pending.AccountURL
		result.MarkedAt = pending.CreatedAt
	}
	if hasFinalize {
		if !hasPending || finalize.OrderURL != pending.OrderURL ||
			finalize.AccountURL != pending.AccountURL ||
			finalize.CSRArtifact != pending.CSRArtifact {
			return mtcOrderStatus{}, errWorkflow
		}
		result.Phase = "finalize-uncertain"
		result.MarkedAt = finalize.CreatedAt
	}
	if hasCreation && !hasPending {
		result.Phase = "creation-uncertain"
		result.OrderURL = creation.KnownOrderURL
		result.AccountURL = creation.AccountURL
		result.MarkedAt = creation.CreatedAt
	}
	if hasCreation && hasPending &&
		creation.KnownOrderURL != "" && creation.KnownOrderURL != pending.OrderURL {
		return mtcOrderStatus{}, errWorkflow
	}
	certificateWait, hasCertificateWait, err := store.ReadCertificateWait()
	if err != nil {
		return mtcOrderStatus{}, err
	}
	if hasCertificateWait && certificateWait.OrderURL == result.OrderURL {
		if hasPending || hasActive && certificateWait.CertificateURL == active.CertificateURL {
			result.CertificateRetryNotBefore = certificateWait.NotBefore
			status, statusErr := state.ObserveRetryWait(certificateWait.NotBefore, certificateWait.RequiresOperator)
			if statusErr != nil {
				return mtcOrderStatus{}, statusErr
			}
			result.RequiresOperatorAction = status.Pending && status.RequiresOperator
		}
	}
	relativeWait, hasRelativeWait, err := store.ReadRelativeWait()
	if err != nil {
		return mtcOrderStatus{}, err
	}
	if hasRelativeWait && hasActive && active.Stage == state.Standalone &&
		relativeWait.OrderURL == active.OrderURL &&
		relativeWait.ServerGeneration == active.ServerGeneration {
		result.RelativeRetryNotBefore = relativeWait.NotBefore
		status, statusErr := state.ObserveRetryWait(relativeWait.NotBefore, relativeWait.RequiresOperator)
		if statusErr != nil {
			return mtcOrderStatus{}, statusErr
		}
		result.RequiresOperatorAction = result.RequiresOperatorAction || status.Pending && status.RequiresOperator
	}
	return result, nil
}

func localCertificateExpiry(store *state.Store, artifact string) (string, error) {
	encoded, err := store.ReadArtifact(artifact)
	if err != nil {
		return "", err
	}
	for len(encoded) != 0 {
		block, rest := pem.Decode(encoded)
		if block == nil || len(block.Headers) != 0 {
			return "", errWorkflow
		}
		if block.Type == "CERTIFICATE" {
			certificate, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return "", errWorkflow
			}
			return certificate.NotAfter.UTC().Format(time.RFC3339), nil
		}
		if block.Type != "CERTIFICATE PROPERTIES" {
			return "", errWorkflow
		}
		encoded = rest
	}
	return "", errWorkflow
}
