//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
	"github.com/BorealCryptosystems/boreal-acme/internal/jose"
)

var errGenericRevocation = errors.New("ACME revocation is unavailable or remains uncertain; inspect the durable intent")

type genericRevocationArgs struct {
	configPath      string
	certificatePath string
	privateKeyPath  string
	signer          genericstate.RevocationSigner
	reason          *int
	confirmRetry    bool
}

type genericRevocationOutput struct {
	CertificateDigest string                       `json:"certificateDigest"`
	Phase             genericstate.RevocationPhase `json:"phase"`
	LocalOnly         bool                         `json:"localOnly,omitempty"`
}

func parseGenericRevocationArgs(args []string) (genericRevocationArgs, error) {
	if len(args) < 1 || args[0] != "revoke" {
		return genericRevocationArgs{}, errGenericACMEConfig
	}
	flags := flag.NewFlagSet("revoke", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var parsed genericRevocationArgs
	var signer, reasonText string
	flags.StringVar(&parsed.configPath, "config", "", "owner-only ACME configuration")
	flags.StringVar(&parsed.certificatePath, "certificate", "", "certificate PEM or DER")
	flags.StringVar(&parsed.privateKeyPath, "private-key", "", "owner-only PKCS#8 leaf key")
	flags.StringVar(&signer, "signer", "", "account or certificate")
	flags.StringVar(&reasonText, "reason", "", "RFC 5280 reason code")
	flags.BoolVar(&parsed.confirmRetry, "confirm-retry", false,
		"explicitly retry the same uncertain revocation")
	if parseUniqueACMEFlags(flags, args[1:]) != nil ||
		!filepath.IsAbs(parsed.configPath) || !filepath.IsAbs(parsed.certificatePath) {
		return genericRevocationArgs{}, errGenericACMEConfig
	}
	parsed.signer = genericstate.RevocationSigner(signer)
	if parsed.signer != genericstate.RevocationAccountKey &&
		parsed.signer != genericstate.RevocationCertificateKey {
		return genericRevocationArgs{}, errGenericACMEConfig
	}
	if parsed.signer == genericstate.RevocationCertificateKey {
		if !filepath.IsAbs(parsed.privateKeyPath) {
			return genericRevocationArgs{}, errGenericACMEConfig
		}
	} else if parsed.privateKeyPath != "" {
		return genericRevocationArgs{}, errGenericACMEConfig
	}
	reasonSupplied := false
	flags.Visit(func(value *flag.Flag) {
		if value.Name == "reason" {
			reasonSupplied = true
		}
	})
	if reasonSupplied {
		value, err := strconv.Atoi(reasonText)
		if err != nil || value < 0 || value > 10 || value == 7 {
			return genericRevocationArgs{}, errGenericACMEConfig
		}
		parsed.reason = &value
	}
	return parsed, nil
}

func runGenericACMERevoke(ctx context.Context, args []string,
	output io.Writer,
) error {
	return runProfileACMERevoke(ctx, args, output, false)
}

func runProfileACMERevoke(ctx context.Context, args []string,
	output io.Writer, mtc bool,
) (result error) {
	if ctx == nil || output == nil {
		return errGenericACMEConfig
	}
	parsed, err := parseGenericRevocationArgs(args)
	if err != nil {
		return err
	}
	config, timeout, err := loadACMEProfileConfig(parsed.configPath, mtc)
	if err != nil {
		return err
	}
	operationContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if operationContext.Err() != nil {
		return operationContext.Err()
	}
	cert, err := readGenericRevocationCertificate(parsed.certificatePath)
	if err != nil {
		return errGenericRevocation
	}
	store, err := config.openStore()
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
		var accountRecord genericstate.Record
		var accountErr error
		accountKey, accountRecord, accountErr = loadGenericAccount(store, config, false)
		if accountErr != nil || accountRecord.Phase != genericstate.Active {
			return errGenericRevocation
		}
		intent.AccountURL = accountRecord.AccountURL
		intent.SignerDigest = accountRecord.KeyDigest
	} else {
		leafKey, err = readGenericRevocationKey(parsed.privateKeyPath, cert)
		if err != nil {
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
	roots, err := genericACMERoots(config.RootCAFile)
	if err != nil {
		return err
	}
	identity, err := genericACMEClientIdentity(config)
	if err != nil {
		return err
	}
	var revoke func(context.Context, *x509.Certificate, *int) error
	if parsed.signer == genericstate.RevocationAccountKey {
		client, clientErr := ca.NewGenericACMEClientWithContext(operationContext,
			genericRevocationAccountClientConfig(config, timeout, roots, identity, accountKey))
		endpoint, approved := approvedGenericRevocationEndpoint(client, config)
		if clientErr != nil || !approved {
			return errGenericRevocation
		}
		intent.EndpointURL = endpoint
		if _, err := selectExistingGenericAccount(operationContext, client, intent.AccountURL); err != nil {
			return errGenericRevocation
		}
		revoke = client.RevokeCertificateWithAccountKeyContext
	} else {
		client, clientErr := ca.NewGenericACMERevocationClientWithContext(operationContext,
			ca.GenericACMERevocationClientConfig{
				DirectoryURL: config.DirectoryURL, AllowedOrigins: config.AllowedOrigins,
				RootCAs: roots, ClientCertificate: identity, Timeout: timeout,
			})
		if clientErr != nil {
			return errGenericRevocation
		}
		endpoint, err := client.RevocationEndpoint()
		if err != nil {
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
	intent.Phase = genericstate.RevocationConfirmed
	if err := store.Close(); err != nil {
		return errGenericRevocation
	}
	store = nil
	return json.NewEncoder(output).Encode(genericRevocationOutput{
		CertificateDigest: intent.CertificateDigest,
		Phase:             intent.Phase,
	})
}

func sameDurableRevocation(a, b genericstate.RevocationIntent) bool {
	if a.FormatVersion != b.FormatVersion || a.DirectoryURL != b.DirectoryURL ||
		a.CertificateDigest != b.CertificateDigest || a.Signer != b.Signer ||
		a.SignerDigest != b.SignerDigest || a.AccountURL != b.AccountURL ||
		(a.Reason == nil) != (b.Reason == nil) {
		return false
	}
	return a.Reason == nil || *a.Reason == *b.Reason
}

// performDurableACMERevocation is shared by ACME profiles. The caller has
// already validated its certificate format, signer, account policy and exact
// endpoint. The callback sends one RFC 8555 revokeCert POST and never retries.
func performDurableACMERevocation(ctx context.Context, store *genericstate.Store,
	intent genericstate.RevocationIntent, confirmRetry bool,
	send func(context.Context) error,
) error {
	if ctx == nil || ctx.Err() != nil || store == nil || send == nil ||
		intent.EndpointURL == "" {
		return errGenericRevocation
	}
	previous, err := store.ReadRevocationIntent()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errGenericRevocation
	}
	if err == nil && previous.Phase == genericstate.RevocationUncertain {
		if !confirmRetry || !sameDurableRevocation(previous, intent) ||
			previous.EndpointURL != intent.EndpointURL {
			return errGenericRevocation
		}
	} else {
		if confirmRetry || err == nil && sameDurableRevocation(previous, intent) {
			return errGenericRevocation
		}
		if err := store.SaveRevocationIntent(intent); err != nil {
			return errGenericRevocation
		}
	}
	requestErr := send(ctx)
	var problem *ca.GenericACMEProblemError
	if requestErr != nil && !(errors.As(requestErr, &problem) &&
		problem.HTTPStatus == 400 &&
		problem.Type == "urn:ietf:params:acme:error:alreadyRevoked") {
		return errGenericRevocation
	}
	intent.Phase = genericstate.RevocationConfirmed
	if err := store.SaveRevocationIntent(intent); err != nil {
		return errGenericRevocation
	}
	return nil
}

func genericRevocationAccountClientConfig(config genericACMEConfig,
	timeout time.Duration, roots *x509.CertPool, identity *tls.Certificate,
	key *jose.JSONWebKey,
) ca.GenericACMEClientConfig {
	return ca.GenericACMEClientConfig{
		DirectoryURL:      config.DirectoryURL,
		AllowedOrigins:    config.AllowedOrigins,
		AccountKey:        key,
		RootCAs:           roots,
		ClientCertificate: identity,
		Timeout:           timeout,
	}
}

func approvedGenericRevocationEndpoint(client *ca.ACMEClient,
	config genericACMEConfig,
) (string, bool) {
	if client == nil {
		return "", false
	}
	directory, err := client.GetDirectory()
	if err != nil || directory == nil || directory.RevokeCert == "" ||
		!acmeflow.ValidApprovedResourceURL(config.DirectoryURL,
			config.AllowedOrigins, directory.RevokeCert) {
		return "", false
	}
	return directory.RevokeCert, true
}

func readGenericRevocationCertificate(path string) (*x509.Certificate, error) {
	data, err := readPublicGenericACMEFile(path, 2<<20)
	if err != nil {
		return nil, err
	}
	encoded := data
	if bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" ||
			len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errGenericRevocation
		}
		encoded = block.Bytes
	}
	if len(encoded) == 0 || len(encoded) > 1<<20 {
		return nil, errGenericRevocation
	}
	cert, err := x509.ParseCertificate(encoded)
	if err != nil || !bytes.Equal(cert.Raw, encoded) {
		return nil, errGenericRevocation
	}
	return cert, nil
}

func readPublicGenericACMEFile(path string, maximum int) ([]byte, error) {
	data, err := readGenericLocalFile(path, maximum, false)
	if err != nil {
		return nil, errGenericRevocation
	}
	return data, nil
}

func readGenericRevocationKey(path string, cert *x509.Certificate) (*jose.JSONWebKey, error) {
	encoded, err := readOwnerFile(path, 64<<10)
	if err != nil {
		return nil, errGenericRevocation
	}
	defer clear(encoded)
	if !bytes.HasPrefix(encoded, []byte("-----BEGIN PRIVATE KEY-----")) {
		return nil, errGenericRevocation
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 ||
		len(bytes.TrimSpace(rest)) != 0 {
		return nil, errGenericRevocation
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errGenericRevocation
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok || cert == nil {
		return nil, errGenericRevocation
	}
	publicDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(publicDER, cert.RawSubjectPublicKeyInfo) {
		return nil, errGenericRevocation
	}
	algorithm := genericRevocationKeyAlgorithm(parsed)
	if algorithm == "" {
		return nil, errGenericRevocation
	}
	if _, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.SignatureAlgorithm(algorithm),
		Key:       parsed,
	}, nil); err != nil {
		return nil, errGenericRevocation
	}
	return &jose.JSONWebKey{Key: parsed, Algorithm: algorithm, Use: "sig"}, nil
}

func genericRevocationKeyAlgorithm(key any) string {
	switch value := key.(type) {
	case *ecdsa.PrivateKey:
		switch value.Curve {
		case elliptic.P256():
			return jose.ES256
		case elliptic.P384():
			return jose.ES384
		case elliptic.P521():
			return jose.ES512
		}
	case *rsa.PrivateKey:
		if value.N.BitLen() >= 2048 {
			return jose.RS256
		}
	case ed25519.PrivateKey:
		return jose.EdDSA
	case *mldsa.PrivateKey:
		switch value.PublicKey().Parameters() {
		case mldsa.MLDSA44():
			return jose.MLDSA44
		case mldsa.MLDSA65():
			return jose.MLDSA65
		case mldsa.MLDSA87():
			return jose.MLDSA87
		}
	}
	return ""
}
