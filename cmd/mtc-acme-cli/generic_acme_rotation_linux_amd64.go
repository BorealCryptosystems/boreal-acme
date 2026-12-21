//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/account"
	"github.com/BorealCryptosystems/boreal-acme/internal/acme"
	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
	"github.com/BorealCryptosystems/boreal-acme/internal/jose"
)

func changeGenericAccountKey(ctx context.Context, client *ca.ACMEClient,
	store *genericstate.Store, record *genericstate.Record,
	config genericACMEConfig, timeout time.Duration, roots *x509.CertPool,
	identity *tls.Certificate,
) (*acme.Account, error) {
	if ctx == nil || ctx.Err() != nil || client == nil || store == nil || record == nil ||
		(record.Phase != genericstate.Active && record.Phase != genericstate.RotationRetryable) {
		return nil, genericstate.ErrState
	}
	hadPriorAttempt := record.Phase == genericstate.RotationRetryable
	directory, err := client.GetDirectory()
	if err != nil || directory == nil || directory.KeyChange == "" ||
		!acmeflow.ValidApprovedResourceURL(config.DirectoryURL,
			config.AllowedOrigins, directory.KeyChange) {
		if hadPriorAttempt {
			return nil, errGenericACMEKeyChangeRetryable
		}
		return nil, errGenericACMEKeyChangeNotSent
	}
	if _, err := selectExistingGenericAccount(ctx, client, record.AccountURL); err != nil {
		return nil, err
	}
	var candidate *jose.JSONWebKey
	if record.Phase == genericstate.Active {
		if err := store.ClearUnreferencedCandidate(*record); err != nil {
			return nil, err
		}
		encoded, key, err := account.Generate()
		if err != nil {
			return nil, err
		}
		defer clear(encoded)
		if err := store.CreateCandidateKey(*record, encoded); err != nil {
			return nil, err
		}
		next := *record
		next.FormatVersion = 2
		if next.ActiveKeySlot == "" {
			next.ActiveKeySlot = "primary"
		}
		next.CandidateDigest = genericstate.DigestKey(encoded)
		next.Phase = genericstate.RotationUncertain
		if err := store.SaveRecord(next); err != nil {
			return nil, err
		}
		*record = next
		candidate = key
	} else {
		encoded, err := store.ReadCandidateKey(*record)
		if err != nil {
			return nil, err
		}
		defer clear(encoded)
		candidate, err = account.Parse(encoded)
		if err != nil {
			return nil, err
		}
		next := *record
		next.Phase = genericstate.RotationUncertain
		if err := store.SaveRecord(next); err != nil {
			return nil, err
		}
		*record = next
	}
	// The uncertain record is durable before the first signed POST. A
	// successful HTTP response is still checked by both account keys.
	requestErr := client.RotateAccountKeyWithKeyContext(ctx, candidate)
	var notSent *ca.ACMEKeyChangeNotSentError
	if errors.As(requestErr, &notSent) {
		if hadPriorAttempt {
			next := *record
			next.Phase = genericstate.RotationRetryable
			if err := store.SaveRecord(next); err != nil {
				return nil, errors.Join(requestErr, err)
			}
			*record = next
			return nil, errGenericACMEKeyChangeRetryable
		}
		if err := restoreGenericAccountAfterKeyChangeRefusal(store, record); err != nil {
			return nil, errors.Join(requestErr, err)
		}
		return nil, errGenericACMEKeyChangeNotSent
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var problem *ca.GenericACMEProblemError
	if !hadPriorAttempt && errors.As(requestErr, &problem) && problem.HTTPStatus >= 400 &&
		problem.HTTPStatus < 500 {
		next := *record
		next.Phase = genericstate.RotationRejected
		if err := store.SaveRecord(next); err != nil {
			return nil, errors.Join(requestErr, err)
		}
		*record = next
	}
	response, reconcileErr := reconcileGenericAccountKey(ctx, store, record,
		config, timeout, roots, identity)
	if reconcileErr != nil {
		return nil, errors.Join(requestErr, reconcileErr)
	}
	return response, nil
}

func reconcileGenericAccountKey(ctx context.Context, store *genericstate.Store,
	record *genericstate.Record, config genericACMEConfig, timeout time.Duration,
	roots *x509.CertPool, identity *tls.Certificate,
) (*acme.Account, error) {
	if ctx == nil || ctx.Err() != nil || store == nil || record == nil ||
		(record.Phase != genericstate.RotationUncertain &&
			record.Phase != genericstate.RotationRetryable &&
			record.Phase != genericstate.RotationRejected) {
		return nil, genericstate.ErrState
	}
	oldEncoded, err := store.ReadSelectedKey(*record)
	if err != nil {
		return nil, err
	}
	defer clear(oldEncoded)
	newEncoded, err := store.ReadCandidateKey(*record)
	if err != nil {
		return nil, err
	}
	defer clear(newEncoded)
	oldKey, err := account.Parse(oldEncoded)
	if err != nil {
		return nil, err
	}
	newKey, err := account.Parse(newEncoded)
	if err != nil {
		return nil, err
	}
	newAccount, newAccepted, err := probeGenericAccountKey(ctx, newKey,
		*record, config, timeout, roots, identity)
	if err != nil {
		return nil, err
	}
	_, oldAccepted, err := probeGenericAccountKey(ctx, oldKey,
		*record, config, timeout, roots, identity)
	if err != nil {
		return nil, err
	}
	switch classifyKeyRotation(newAccepted, oldAccepted) {
	case rotationConfirmed:
		oldDigest := record.KeyDigest
		next := *record
		next.KeyDigest = next.CandidateDigest
		next.CandidateDigest = oldDigest
		if next.ActiveKeySlot == "primary" {
			next.ActiveKeySlot = "secondary"
		} else {
			next.ActiveKeySlot = "primary"
		}
		next.Phase = genericstate.RotationCleanup
		if err := store.SaveRecord(next); err != nil {
			return nil, err
		}
		*record = next
		if err := finishGenericKeyCleanup(store, record); err != nil {
			return nil, err
		}
		return newAccount, nil
	case rotationOldKeyOnly:
		if record.Phase == genericstate.RotationRejected {
			if err := restoreGenericAccountAfterKeyChangeRefusal(store, record); err != nil {
				return nil, err
			}
			return nil, errGenericACMEKeyChangeRejected
		}
		next := *record
		next.Phase = genericstate.RotationRetryable
		if err := store.SaveRecord(next); err != nil {
			return nil, err
		}
		*record = next
		return nil, errGenericACMEKeyChangeRetryable
	}
	if record.Phase == genericstate.RotationRejected {
		next := *record
		next.Phase = genericstate.RotationUncertain
		if err := store.SaveRecord(next); err != nil {
			return nil, err
		}
		*record = next
	}
	return nil, errGenericACMEKeyChangeAmbiguous
}

func restoreGenericAccountAfterKeyChangeRefusal(store *genericstate.Store,
	record *genericstate.Record,
) error {
	if store == nil || record == nil ||
		(record.Phase != genericstate.RotationUncertain &&
			record.Phase != genericstate.RotationRejected) {
		return genericstate.ErrState
	}
	oldKey, err := store.ReadSelectedKey(*record)
	if err != nil {
		return err
	}
	clear(oldKey)
	candidate, err := store.ReadCandidateKey(*record)
	if err != nil {
		return err
	}
	clear(candidate)
	next := *record
	next.CandidateDigest = ""
	next.Phase = genericstate.Active
	if err := store.SaveRecord(next); err != nil {
		return err
	}
	*record = next
	return store.ClearUnreferencedCandidate(next)
}

type keyRotationDecision uint8

const (
	rotationAmbiguous keyRotationDecision = iota
	rotationOldKeyOnly
	rotationConfirmed
)

func classifyKeyRotation(newAccepted, oldAccepted bool) keyRotationDecision {
	if newAccepted && !oldAccepted {
		return rotationConfirmed
	}
	if oldAccepted && !newAccepted {
		return rotationOldKeyOnly
	}
	return rotationAmbiguous
}

func finishGenericKeyCleanup(store *genericstate.Store,
	record *genericstate.Record,
) error {
	if store == nil || record == nil || record.Phase != genericstate.RotationCleanup {
		return genericstate.ErrState
	}
	if err := store.RemoveInactiveKey(*record); err != nil {
		return err
	}
	next := *record
	next.CandidateDigest = ""
	next.Phase = genericstate.Active
	if err := store.SaveRecord(next); err != nil {
		return err
	}
	*record = next
	return nil
}

func probeGenericAccountKey(ctx context.Context, key *jose.JSONWebKey,
	record genericstate.Record, config genericACMEConfig, timeout time.Duration,
	roots *x509.CertPool, identity *tls.Certificate,
) (*acme.Account, bool, error) {
	client, err := ca.NewGenericACMEClientWithContext(ctx, ca.GenericACMEClientConfig{
		DirectoryURL: config.DirectoryURL, AccountKey: key,
		AllowedOrigins: config.AllowedOrigins, RootCAs: roots,
		ClientCertificate: identity, Timeout: timeout,
		AllowMissingAccountOrders: config.MTCIssuanceOnly,
	})
	if err != nil {
		return nil, false, err
	}
	response, err := client.RecoverExistingACMEAccountContext(ctx)
	if err != nil {
		if accountKeyRejected(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if client.AccountURL() != record.AccountURL || response.Status != acme.StatusValid {
		return nil, false, genericstate.ErrState
	}
	return response, true, nil
}

func accountKeyRejected(err error) bool {
	var problem *ca.GenericACMEProblemError
	return errors.As(err, &problem) && problem.HTTPStatus == 400 &&
		problem.Type == "urn:ietf:params:acme:error:accountDoesNotExist"
}
