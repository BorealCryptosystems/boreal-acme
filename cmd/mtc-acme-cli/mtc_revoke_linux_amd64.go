//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"os"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/dnsidentity"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
	"github.com/BorealCryptosystems/boreal-acme/internal/jose"
	mtccert "github.com/BorealCryptosystems/boreal-acme/internal/mtc/certificate"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

// runMTCRevoke sends the same RFC 8555 revokeCert mutation as acme revoke,
// while binding the request and durable intent to the MTC profile's store.
// The proof OID is a profile check, not a local trust assertion.
func runMTCRevoke(ctx context.Context, args []string, output io.Writer) (result error) {
	if ctx == nil || output == nil {
		return errGenericRevocation
	}
	parsed, err := parseGenericRevocationArgs(args)
	if err != nil {
		return err
	}
	config, limits, err := loadConfig(parsed.configPath)
	if err != nil {
		return err
	}
	operationContext, cancel := context.WithTimeout(ctx, limits.operation)
	defer cancel()
	if operationContext.Err() != nil {
		return operationContext.Err()
	}
	cert, err := readGenericRevocationCertificate(parsed.certificatePath)
	if err != nil || !isConfiguredMTCRevocationCertificate(cert, config.Domain) {
		return errGenericRevocation
	}
	mtcStore, err := state.Open(config.StateDirectory)
	if err != nil {
		return errMTCStateUnavailable
	}
	defer func() { result = errors.Join(result, mtcStore.Close()) }()
	accountPath, err := mtcStore.AccountDirectory(
		parsed.signer == genericstate.RevocationCertificateKey)
	if err != nil {
		return errMTCAccount
	}
	store, err := genericstate.OpenMTCAccount(accountPath)
	if err != nil {
		return errGenericRevocation
	}
	defer func() {
		if store != nil {
			result = errors.Join(result, store.Close())
		}
	}()
	intent := genericstate.RevocationIntent{
		FormatVersion:     1,
		DirectoryURL:      config.DirectoryURL,
		CertificateDigest: genericstate.DigestPublicData(cert.Raw),
		Signer:            parsed.signer,
		Reason:            parsed.reason,
		Phase:             genericstate.RevocationUncertain,
	}
	var accountKey *jose.JSONWebKey
	var leafKey *jose.JSONWebKey
	if parsed.signer == genericstate.RevocationAccountKey {
		var record genericstate.Record
		accountKey, record, err = loadGenericAccount(store,
			genericACMEConfig{DirectoryURL: config.DirectoryURL}, false)
		if err != nil || record.Phase != genericstate.Active {
			return errMTCAccount
		}
		intent.AccountURL = record.AccountURL
		intent.SignerDigest = record.KeyDigest
	} else {
		leafKey, err = readGenericRevocationKey(parsed.privateKeyPath, cert)
		if err != nil || leafKey.Algorithm != jose.MLDSA87 {
			return errGenericRevocation
		}
		intent.SignerDigest = genericstate.DigestPublicData(cert.RawSubjectPublicKeyInfo)
	}
	previous, err := store.ReadRevocationIntent()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errGenericRevocation
	}
	if err == nil {
		if previous.Phase == genericstate.RevocationUncertain {
			if !parsed.confirmRetry || !sameDurableRevocation(previous, intent) {
				return errGenericRevocation
			}
		} else if parsed.confirmRetry {
			return errGenericRevocation
		} else if sameDurableRevocation(previous, intent) {
			if err := store.Close(); err != nil {
				return errGenericRevocation
			}
			store = nil
			return json.NewEncoder(output).Encode(genericRevocationOutput{
				CertificateDigest: intent.CertificateDigest,
				Phase:             genericstate.RevocationConfirmed,
				LocalOnly:         true,
			})
		}
	} else if parsed.confirmRetry {
		return errGenericRevocation
	}
	roots, err := genericACMERoots(config.CARoot)
	if err != nil {
		return errGenericRevocation
	}
	var revoke func(context.Context, *x509.Certificate, *int) error
	if parsed.signer == genericstate.RevocationAccountKey {
		client, clientErr := ca.NewGenericACMEClientWithContext(operationContext,
			ca.GenericACMEClientConfig{
				DirectoryURL: config.DirectoryURL, AllowedOrigins: config.AllowedOrigins,
				AccountKey: accountKey, RootCAs: roots, Timeout: limits.acme,
			})
		endpoint, approved := approvedGenericRevocationEndpoint(client,
			genericACMEConfig{DirectoryURL: config.DirectoryURL,
				AllowedOrigins: config.AllowedOrigins})
		if clientErr != nil || !approved {
			return errGenericRevocation
		}
		intent.EndpointURL = endpoint
		if _, err := selectExistingGenericAccount(operationContext,
			client, intent.AccountURL); err != nil {
			return errGenericRevocation
		}
		revoke = client.RevokeCertificateWithAccountKeyContext
	} else {
		client, clientErr := ca.NewGenericACMERevocationClientWithContext(operationContext,
			ca.GenericACMERevocationClientConfig{
				DirectoryURL: config.DirectoryURL, AllowedOrigins: config.AllowedOrigins,
				RootCAs: roots, Timeout: limits.acme,
			})
		if clientErr != nil {
			return errGenericRevocation
		}
		endpoint, endpointErr := client.RevocationEndpoint()
		if endpointErr != nil || !acmeflow.ValidApprovedResourceURL(
			config.DirectoryURL, config.AllowedOrigins, endpoint) {
			return errGenericRevocation
		}
		intent.EndpointURL = endpoint
		revoke = func(ctx context.Context, cert *x509.Certificate, reason *int) error {
			return client.RevokeCertificateWithCertificateKeyContext(ctx, cert, leafKey, reason)
		}
	}
	if err := performDurableACMERevocation(operationContext, store, intent,
		parsed.confirmRetry, func(ctx context.Context) error {
			return revoke(ctx, cert, parsed.reason)
		}); err != nil {
		return err
	}
	if err := store.Close(); err != nil {
		return errGenericRevocation
	}
	store = nil
	return json.NewEncoder(output).Encode(genericRevocationOutput{
		CertificateDigest: intent.CertificateDigest,
		Phase:             genericstate.RevocationConfirmed,
	})
}

func isConfiguredMTCRevocationCertificate(cert *x509.Certificate, domain string) bool {
	return cert != nil && cert.SerialNumber != nil && cert.SerialNumber.Sign() > 0 &&
		cert.SerialNumber.BitLen() <= 64 && cert.SerialNumber.Uint64()>>48 != 0 &&
		mtccert.HasMTCProofAlgorithm(cert.Raw) && len(cert.DNSNames) == 1 &&
		dnsidentity.EqualResponseName(cert.DNSNames[0], domain) &&
		len(cert.IPAddresses) == 0 &&
		len(cert.EmailAddresses) == 0 && len(cert.URIs) == 0
}
