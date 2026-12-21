// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
)

type verifiedGenericPredecessor struct {
	certificate *x509.Certificate
	digest      string
	identifiers []acme.Identifier
	verifiedAt  time.Time
}

// A predecessor is read from a completed local operation and fetched again
// through the same account. The verified chain, CSR, names, and public key
// bind the replacement to one certificate, not just a filename or DNS name.
func readVerifiedGenericPredecessor(ctx context.Context,
	session *genericACMESession, operationID string, verifiedAt time.Time,
) (*verifiedGenericPredecessor, error) {
	resumeAt := verifiedAt

	previous, err := session.store.ReadOrderState(operationID)
	if err != nil || previous.Valid == nil ||
		previous.Identity.AccountURL != session.record.AccountURL {
		return nil, errGenericOrder
	}
	oldCSR, err := x509.ParseCertificateRequest(previous.Identity.CSRDER)
	if err != nil {
		return nil, errGenericOrder
	}
	identifiers, err := acmeflow.GenericCSRIdentifiers(oldCSR)
	if err != nil {
		return nil, errGenericOrder
	}
	order, err := session.client.GetGenericOrderContext(ctx, previous.Valid.URL)
	if err != nil || order == nil || order.Status != acme.StatusValid ||
		validateGenericOrderSnapshot(previous, order) != nil ||
		order.CertificateURL != previous.Valid.CertificateURL {
		return nil, errGenericOrder
	}
	if verifiedAt.IsZero() {
		verifiedAt = time.Now().UTC()
		if !session.config.mtcProfile {
			resumeAt = verifiedAt
		}
	}
	leaf, _, err := verifyProfileCertificate(ctx, session,
		order.CertificateURL, oldCSR, identifiers, resumeAt)
	if err != nil {
		return nil, errGenericOrder
	}
	digest := sha256.Sum256(leaf.Raw)
	return &verifiedGenericPredecessor{
		certificate: leaf,
		digest:      hex.EncodeToString(digest[:]),
		identifiers: identifiers,
		verifiedAt:  verifiedAt,
	}, nil
}

func prepareGenericRenewal(ctx context.Context, session *genericACMESession,
	operation, previousOperationID string, csr *x509.CertificateRequest,
	identifiers []acme.Identifier,
) (genericstate.OrderIdentity, error) {
	previous, err := readVerifiedGenericPredecessor(ctx, session,
		previousOperationID, time.Time{})
	if err != nil || csr == nil || previous == nil ||
		!sameGenericDNSIdentifiers(identifiers, previous.identifiers) {
		return genericstate.OrderIdentity{}, errGenericOrder
	}
	sameKey := bytes.Equal(csr.RawSubjectPublicKeyInfo,
		previous.certificate.RawSubjectPublicKeyInfo)
	if operation == "renew" && !sameKey || operation == "rekey" && sameKey {
		return genericstate.OrderIdentity{}, errGenericOrder
	}
	directory, err := session.client.GetDirectory()
	if err != nil || directory == nil {
		return genericstate.OrderIdentity{}, errGenericOrder
	}
	identity := genericstate.OrderIdentity{
		Operation:           operation,
		AccountURL:          session.record.AccountURL,
		CSRDER:              bytes.Clone(csr.Raw),
		PreviousOperationID: previousOperationID,
		PreviousCertDigest:  previous.digest,
		PreviousVerifiedAt:  previous.verifiedAt.UTC().Format(time.RFC3339Nano),
	}
	for _, identifier := range identifiers {
		identity.Identifiers = append(identity.Identifiers, identifier.Value)
	}
	if directory.RenewalInfo != "" {
		identity.Replaces, err = acme.ARIIdentifier(previous.certificate)
		if err != nil {
			return genericstate.OrderIdentity{}, errGenericOrder
		}
	}
	return identity, nil
}

func verifyGenericRenewalIdentity(ctx context.Context,
	session *genericACMESession, state genericstate.OrderState,
) error {
	if state.Identity.Operation == "issue" {
		return nil
	}
	if state.Identity.Operation != "renew" && state.Identity.Operation != "rekey" {
		return errGenericOrder
	}
	verifiedAt, err := time.Parse(time.RFC3339Nano,
		state.Identity.PreviousVerifiedAt)
	if err != nil || verifiedAt.IsZero() || verifiedAt.After(time.Now()) {
		return errGenericOrder
	}
	previous, err := readVerifiedGenericPredecessor(ctx, session,
		state.Identity.PreviousOperationID, verifiedAt)
	if err != nil || previous == nil ||
		previous.digest != state.Identity.PreviousCertDigest {
		return errGenericOrder
	}
	csr, err := x509.ParseCertificateRequest(state.Identity.CSRDER)
	if err != nil || csr.CheckSignature() != nil {
		return errGenericOrder
	}
	identifiers, err := acmeflow.GenericCSRIdentifiers(csr)
	if err != nil || !sameGenericDNSIdentifiers(identifiers,
		previous.identifiers) {
		return errGenericOrder
	}
	sameKey := bytes.Equal(csr.RawSubjectPublicKeyInfo,
		previous.certificate.RawSubjectPublicKeyInfo)
	if state.Identity.Operation == "renew" && !sameKey ||
		state.Identity.Operation == "rekey" && sameKey {
		return errGenericOrder
	}
	if state.Identity.Replaces != "" {
		canonical, err := acme.ARIIdentifier(previous.certificate)
		if err != nil || canonical != state.Identity.Replaces {
			return errGenericOrder
		}
	}
	return nil
}

func sameGenericDNSIdentifiers(current, previous []acme.Identifier) bool {
	if len(current) == 0 || len(current) != len(previous) {
		return false
	}
	remaining := make(map[string]bool, len(previous))
	for _, identifier := range previous {
		if identifier.Type != acme.DNS || remaining[identifier.Value] {
			return false
		}
		remaining[identifier.Value] = true
	}
	for _, identifier := range current {
		if identifier.Type != acme.DNS || !remaining[identifier.Value] {
			return false
		}
		delete(remaining, identifier.Value)
	}
	return len(remaining) == 0
}

func readGenericRenewalInfo(ctx context.Context, session *genericACMESession,
	previousOperationID string, output io.Writer,
) error {
	previous, err := readVerifiedGenericPredecessor(ctx, session,
		previousOperationID, time.Time{})
	if err != nil {
		return errGenericOrder
	}
	directory, err := session.client.GetDirectory()
	if err != nil || directory == nil || directory.RenewalInfo == "" {
		return errGenericOrder
	}
	info, err := session.client.GetRenewalInfo(ctx, previous.certificate)
	if err != nil || info == nil {
		return errGenericOrder
	}
	return json.NewEncoder(output).Encode(struct {
		PreviousOperationID string    `json:"previousOperationID"`
		SuggestedStart      time.Time `json:"suggestedStart"`
		SuggestedEnd        time.Time `json:"suggestedEnd"`
		RetryAfter          string    `json:"retryAfter"`
		ExplanationURL      string    `json:"explanationURL,omitempty"`
	}{
		PreviousOperationID: previousOperationID,
		SuggestedStart:      info.SuggestedWindow.Start,
		SuggestedEnd:        info.SuggestedWindow.End,
		RetryAfter:          info.RetryAfter.String(),
		ExplanationURL:      info.ExplanationURL,
	})
}
