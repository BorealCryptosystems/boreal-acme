// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/acme"
	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
)

func createGenericOrder(ctx context.Context, session *genericACMESession,
	args genericOrderArgs, output io.Writer,
) error {
	if _, err := session.store.ReadAuthorizationIntent(); err == nil || !errors.Is(err, os.ErrNotExist) {
		return errGenericOrderPending
	}
	if args.generateP256 || args.subjectKeyPath != "" {
		if err := session.store.PrepareOrderSlot(); err != nil {
			return errGenericOrder
		}
	}
	id, err := genericstate.NewOrderOperationID()
	if err != nil {
		return errGenericOrder
	}
	csr, subjectKeyDigest, err := prepareClassicSubject(args, session.config,
		id, session.record.AccountURL)
	if err != nil {
		return errGenericOrder
	}
	identifiers, err := acmeflow.GenericCSRIdentifiers(csr)
	if err != nil {
		return errGenericOrder
	}
	if err := validateMTCTrustReady(session.config, identifiers); err != nil {
		return err
	}
	names := make([]string, 0, len(identifiers))
	for _, identifier := range identifiers {
		names = append(names, identifier.Value)
	}
	identity := genericstate.OrderIdentity{
		Operation:   args.command,
		AccountURL:  session.record.AccountURL,
		CSRDER:      bytes.Clone(csr.Raw),
		Identifiers: names,
		CertProfile: args.certProfile,
	}
	if args.command == "renew" || args.command == "rekey" {
		identity, err = prepareGenericRenewal(ctx, session, args.command,
			args.previousOperationID, csr, identifiers)
		if err != nil {
			return errGenericOrder
		}
	}
	if subjectKeyDigest != "" {
		identity.InstallDirectory = session.config.InstallDirectory
		identity.SubjectKeyDigest = subjectKeyDigest
	}
	state := genericstate.OrderState{
		FormatVersion:     1,
		OperationID:       id,
		Identity:          identity,
		CreationUncertain: &genericstate.OrderCreation{},
	}
	if err := session.store.CreateOrderState(state); err != nil {
		return errGenericOrder
	}
	order, err := session.client.NewGenericOrderWithProfileContext(ctx, identifiers,
		state.Identity.Replaces, state.Identity.CertProfile)
	if err != nil {
		var uncertain *ca.ACMEOrderCreationUncertainError
		var problem *ca.GenericACMEProblemError
		alreadyReplaced := errors.As(err, &problem) &&
			problem.Type == "urn:ietf:params:acme:error:alreadyReplaced"
		if !errors.As(err, &uncertain) && !alreadyReplaced {
			next := state
			next.CreationUncertain = nil
			next.CreationRejected = &genericstate.OrderCreation{}
			if saveErr := session.store.ReplaceOrderState(state, next); saveErr != nil {
				return errGenericOrderPending
			}
			return errGenericOrder
		}
		if errors.As(err, &uncertain) && uncertain.OrderURL != "" &&
			acmeflow.ValidApprovedResourceURL(session.config.DirectoryURL,
				session.config.AllowedOrigins, uncertain.OrderURL) {
			next := state
			next.CreationUncertain = &genericstate.OrderCreation{
				KnownURL: uncertain.OrderURL,
			}
			if saveErr := session.store.ReplaceOrderState(state, next); saveErr != nil {
				return errGenericOrderPending
			}
			state = next
		}
		if encodeErr := json.NewEncoder(output).Encode(genericOrderOutput{
			OperationID:         id,
			Operation:           args.command,
			PreviousOperationID: state.Identity.PreviousOperationID,
			LocalState:          "creation-uncertain",
			OrderURL:            orderStateURL(state),
		}); encodeErr != nil {
			return errors.Join(errGenericOrderPending, encodeErr)
		}
		return errGenericOrderPending
	}
	if acmeflow.MatchGenericOrderIdentifiers(order, identifiers) != nil ||
		state.Identity.CertProfile != "" && order.Profile != state.Identity.CertProfile ||
		order.Replaces != state.Identity.Replaces || order.ID == "" {
		return errGenericOrderPending
	}
	next := orderStateFromSnapshot(state, order)
	if err := session.store.ReplaceOrderState(state, next); err != nil {
		return errGenericOrderPending
	}
	return continueGenericOrder(ctx, session, next, order, false, output)
}

func resumeGenericOrder(ctx context.Context, session *genericACMESession,
	args genericOrderArgs, output io.Writer,
) error {
	state, err := session.store.ReadOrderState(args.operationID)
	if err != nil || state.Identity.AccountURL != session.record.AccountURL ||
		(state.Invalid != nil || state.CreationRejected != nil) {
		return errGenericOrder
	}
	if args.orderURL != "" && !acmeflow.ValidApprovedResourceURL(
		session.config.DirectoryURL, session.config.AllowedOrigins,
		args.orderURL) {
		return errGenericOrder
	}
	if err := verifyGenericRenewalIdentity(ctx, session, state); err != nil {
		return errGenericOrder
	}
	if err := verifyPreparedClassic(state, session.config); err != nil {
		return errGenericOrder
	}
	endpoint := orderStateURL(state)
	if state.CreationUncertain != nil {
		if !args.adopt || args.orderURL == "" ||
			(state.CreationUncertain.KnownURL != "" &&
				state.CreationUncertain.KnownURL != args.orderURL) ||
			!acmeflow.ValidApprovedResourceURL(session.config.DirectoryURL,
				session.config.AllowedOrigins, args.orderURL) {
			return errGenericOrderPending
		}
		endpoint = args.orderURL
	} else if args.adopt || args.orderURL != "" {
		return errGenericACMEConfig
	}
	if !acmeflow.ValidApprovedResourceURL(session.config.DirectoryURL,
		session.config.AllowedOrigins, endpoint) {
		return errGenericOrder
	}
	order, err := session.client.GetGenericOrderContext(ctx, endpoint)
	if err != nil {
		return errGenericOrderPending
	}
	if state.CreationUncertain != nil {
		candidate := state
		candidate.CreationUncertain = &genericstate.OrderCreation{KnownURL: endpoint}
		if validateGenericOrderSnapshot(candidate, order) != nil {
			return errGenericOrder
		}
		if !sameGenericOrderLocalState(state, candidate) {
			if err := session.store.ReplaceOrderState(state, candidate); err != nil {
				return errGenericOrderPending
			}
		}
		state = candidate
	} else if validateGenericOrderSnapshot(state, order) != nil {
		return errGenericOrder
	}
	return continueGenericOrder(ctx, session, state, order,
		args.confirmFinalizeRetry, output)
}

func continueGenericOrder(ctx context.Context, session *genericACMESession,
	state genericstate.OrderState, order *acme.Order,
	confirmFinalizeRetry bool, output io.Writer,
) error {
	if err := validateGenericOrderSnapshot(state, order); err != nil {
		return err
	}
	if state.FinalizeUncertain != nil && order.Status == acme.StatusReady &&
		!confirmFinalizeRetry {
		if err := json.NewEncoder(output).Encode(genericOrderOutput{
			OperationID:  state.OperationID,
			LocalState:   "finalize-uncertain",
			OrderURL:     order.ID,
			RemoteStatus: order.Status,
			Identifiers:  order.Identifiers,
		}); err != nil {
			return errors.Join(errGenericOrderPending, err)
		}
		return errGenericOrderPending
	}
	if state.FinalizeUncertain != nil && order.Status == acme.StatusPending {
		return errGenericOrderPending
	}
	if order.Status == acme.StatusReady {
		if !order.ExpiresAt.IsZero() && !time.Now().Before(order.ExpiresAt) {
			return errGenericOrder
		}
		if state.FinalizeUncertain == nil {
			next := orderStateFromSnapshot(state, order)
			if err := session.store.ReplaceOrderState(state, next); err != nil {
				return errGenericOrder
			}
			state = next
		}
		if state.FinalizeUncertain == nil {
			next := state
			next.Ready = nil
			next.FinalizeUncertain = &genericstate.FinalizeResource{
				OrderResource: *orderResource(order),
				Attempts:      1,
			}
			if err := session.store.ReplaceOrderState(state, next); err != nil {
				return errGenericOrder
			}
			state = next
		} else {
			if !confirmFinalizeRetry || state.FinalizeUncertain.Attempts == 0 ||
				state.FinalizeUncertain.Attempts >= genericstate.MaxFinalizeAttempts {
				return errGenericOrderPending
			}
			next := state
			reserved := *state.FinalizeUncertain
			reserved.Attempts++
			next.FinalizeUncertain = &reserved
			if err := session.store.ReplaceOrderState(state, next); err != nil {
				return errGenericOrderPending
			}
			state = next
		}
		finalized, err := session.client.FinalizeGenericOrderContext(ctx,
			order.ID, order.FinalizeURL, state.Identity.CSRDER)
		if err != nil {
			return errGenericOrderPending
		}
		if validateGenericOrderSnapshot(state, finalized) != nil ||
			finalized.Status == acme.StatusReady ||
			finalized.Status == acme.StatusPending {
			return errGenericOrderPending
		}
		order = finalized
	}
	next := orderStateFromSnapshot(state, order)
	if !sameGenericOrderLocalState(state, next) {
		if err := session.store.ReplaceOrderState(state, next); err != nil {
			return errGenericOrder
		}
		state = next
	}
	completed := genericOrderOutput{
		OperationID:         state.OperationID,
		Operation:           state.Identity.Operation,
		PreviousOperationID: state.Identity.PreviousOperationID,
		LocalState:          orderStateName(state),
		OrderURL:            order.ID,
		RemoteStatus:        order.Status,
		Identifiers:         order.Identifiers,
		CertificateURL:      order.CertificateURL,
	}
	switch order.Status {
	case acme.StatusPending:
		var err error
		completed.Authorizations, err = inspectGenericOrderAuthorizations(ctx,
			session, order)
		if err != nil {
			return errGenericOrder
		}
	case acme.StatusValid:
		csr, err := x509.ParseCertificateRequest(state.Identity.CSRDER)
		if err != nil || csr.CheckSignature() != nil || order.CertificateURL == "" {
			return errGenericOrder
		}
		if session.config.MTCIssuanceOnly {
			unverified, err := fetchUnverifiedStandalone(ctx, session,
				order.CertificateURL, csr)
			if err != nil {
				return err
			}
			completed.MTCUnverifiedPEM = string(unverified)
			completed.VerificationStatus = "unverified"
			break
		}
		_, certificateChain, err := verifyProfileCertificate(ctx, session,
			order.CertificateURL, csr, order.Identifiers, time.Time{})
		if err != nil {
			return err
		}
		if session.config.mtcProfile {
			completed.MTCStandalonePEM = string(certificateChain)
		} else {
			active, err := promoteClassicCertificate(session, state,
				order.ID, certificateChain)
			if err != nil {
				return errGenericOrderPending
			}
			completed.CertificateChain = string(certificateChain)
			if active {
				completed.CurrentPointer = classicInstallPath(session.config)
			}
		}
	}
	if err := json.NewEncoder(output).Encode(completed); err != nil {
		return err
	}
	if order.Status == acme.StatusValid {
		return nil
	}
	if order.Status == acme.StatusInvalid {
		return errGenericOrder
	}
	return errGenericOrderPending
}

func readGenericCSR(path string) (*x509.CertificateRequest, error) {
	data, err := readOwnerFile(path, 1<<20)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	if block, rest := pem.Decode(data); block != nil {
		if block.Type != "CERTIFICATE REQUEST" ||
			len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
			return nil, errGenericOrder
		}
		return x509.ParseCertificateRequest(block.Bytes)
	}
	return x509.ParseCertificateRequest(bytes.Clone(data))
}

func orderResource(order *acme.Order) *genericstate.OrderResource {
	return &genericstate.OrderResource{
		URL:            order.ID,
		FinalizeURL:    order.FinalizeURL,
		CertificateURL: order.CertificateURL,
	}
}

func orderStateFromSnapshot(previous genericstate.OrderState,
	order *acme.Order,
) genericstate.OrderState {
	next := genericstate.OrderState{
		FormatVersion: previous.FormatVersion,
		OperationID:   previous.OperationID,
		Identity:      previous.Identity,
	}
	resource := orderResource(order)
	switch order.Status {
	case acme.StatusPending:
		next.KnownPending = resource
	case acme.StatusReady:
		next.Ready = resource
	case acme.StatusProcessing:
		next.Processing = resource
	case acme.StatusValid:
		next.Valid = resource
	case acme.StatusInvalid:
		next.Invalid = resource
	}
	return next
}

func sameGenericOrderLocalState(left, right genericstate.OrderState) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
}
