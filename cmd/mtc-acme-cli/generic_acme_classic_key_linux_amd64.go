// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"path/filepath"

	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/classicinstall"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
)

// prepareClassicSubject persists a local key before newOrder. A CSR without
// a local key remains an external-key export path with no managed install.
func prepareClassicSubject(args genericOrderArgs, config genericACMEConfig,
	operationID, accountURL string,
) (*x509.CertificateRequest, string, error) {
	if config.mtcProfile {
		if args.generateP256 || args.subjectKeyPath != "" {
			return nil, "", errGenericACMEConfig
		}
		csr, err := readGenericCSR(args.csrPath)
		return csr, "", err
	}
	var csr *x509.CertificateRequest
	var key []byte
	var err error
	if args.generateP256 {
		if config.InstallDirectory == "" {
			return nil, "", errGenericACMEConfig
		}
		csr, key, err = generateClassicP256CSR(args.domains)
	} else {
		csr, err = readGenericCSR(args.csrPath)
		if err == nil && args.subjectKeyPath != "" {
			if config.InstallDirectory == "" {
				return nil, "", errGenericACMEConfig
			}
			key, err = readOwnerFile(args.subjectKeyPath, 64<<10)
		}
	}
	if err != nil || csr == nil {
		return nil, "", errGenericOrder
	}
	defer clear(key)
	if len(key) == 0 {
		return csr, "", nil
	}
	install, err := classicinstall.Open(config.InstallDirectory)
	if err != nil {
		return nil, "", errGenericOrder
	}
	activeID, activeErr := install.ActiveOperationID()
	if activeErr != nil || activeID != "" &&
		(args.command == "issue" || activeID != args.previousOperationID) {
		return nil, "", errors.Join(errGenericOrder, install.Close())
	}
	digest, err := install.Prepare(operationID, config.DirectoryURL,
		accountURL, key, csr)
	closeErr := install.Close()
	if err != nil || closeErr != nil {
		return nil, "", errGenericOrder
	}
	return csr, digest, nil
}

func generateClassicP256CSR(domains []string) (*x509.CertificateRequest,
	[]byte, error,
) {
	if len(domains) == 0 || len(domains) > 100 {
		return nil, nil, errGenericOrder
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	defer clear(privateDER)
	privatePEM := pem.EncodeToMemory(&pem.Block{
		Type: "PRIVATE KEY", Bytes: privateDER,
	})
	requestDER, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: domains[0]},
			DNSNames: domains,
		}, key)
	if err != nil {
		clear(privatePEM)
		return nil, nil, err
	}
	request, err := x509.ParseCertificateRequest(requestDER)
	if err != nil || request.CheckSignature() != nil {
		clear(privatePEM)
		return nil, nil, errGenericOrder
	}
	identifiers, err := acmeflow.GenericCSRIdentifiers(request)
	if err != nil || len(identifiers) != len(domains) {
		clear(privatePEM)
		return nil, nil, errGenericOrder
	}
	return request, privatePEM, nil
}

func verifyPreparedClassic(state genericstate.OrderState,
	config genericACMEConfig,
) error {
	if state.Identity.SubjectKeyDigest == "" {
		return nil
	}
	if config.mtcProfile || config.InstallDirectory == "" ||
		state.Identity.InstallDirectory != config.InstallDirectory {
		return errGenericOrder
	}
	csr, err := x509.ParseCertificateRequest(state.Identity.CSRDER)
	if err != nil || csr.CheckSignature() != nil {
		return errGenericOrder
	}
	install, err := classicinstall.Open(config.InstallDirectory)
	if err != nil {
		return errGenericOrder
	}
	if state.Valid != nil {
		activeID, activeErr := install.ActiveOperationID()
		if activeErr != nil {
			return errors.Join(errGenericOrder, install.Close())
		}
		if activeID != "" && activeID != state.OperationID &&
			activeID != state.Identity.PreviousOperationID {
			if err := install.Close(); err != nil {
				return errGenericOrder
			}
			return nil
		}
	}
	verifyErr := install.VerifyPrepared(state.OperationID,
		config.DirectoryURL, state.Identity.AccountURL,
		state.Identity.SubjectKeyDigest, csr)
	closeErr := install.Close()
	if verifyErr != nil || closeErr != nil {
		return errGenericOrder
	}
	return nil
}

func promoteClassicCertificate(session *genericACMESession,
	state genericstate.OrderState, orderURL string, chain []byte,
) (bool, error) {
	if state.Identity.SubjectKeyDigest == "" {
		return false, nil
	}
	if session.config.mtcProfile ||
		state.Identity.InstallDirectory != session.config.InstallDirectory {
		return false, errGenericOrder
	}
	csr, err := x509.ParseCertificateRequest(state.Identity.CSRDER)
	if err != nil || csr.CheckSignature() != nil {
		return false, errGenericOrder
	}
	ids, err := session.store.ListOrderOperationIDs()
	if err != nil {
		return false, errGenericOrder
	}
	protected := make(map[string]bool)
	for _, id := range ids {
		current, err := session.store.ReadOrderState(id)
		if err != nil {
			return false, errGenericOrder
		}
		if current.Identity.InstallDirectory == session.config.InstallDirectory &&
			current.Valid == nil && current.Invalid == nil &&
			current.CreationRejected == nil {
			protected[id] = true
		}
	}
	install, err := classicinstall.Open(session.config.InstallDirectory)
	if err != nil {
		return false, errGenericOrder
	}
	activeID, activeErr := install.ActiveOperationID()
	if activeErr != nil {
		return false, errors.Join(errGenericOrder, install.Close())
	}
	if activeID != "" && activeID != state.OperationID &&
		activeID != state.Identity.PreviousOperationID {
		if closeErr := install.Close(); closeErr != nil {
			return false, errGenericOrder
		}
		return false, nil
	}
	promoteErr := install.Promote(state.OperationID,
		state.Identity.PreviousOperationID,
		session.config.DirectoryURL, session.record.AccountURL,
		orderURL, state.Identity.SubjectKeyDigest, csr, chain,
		session.config.RetainGenerations, protected)
	if promoteErr == nil {
		_, _, promoteErr = install.Current()
	}
	closeErr := install.Close()
	if errors.Is(promoteErr, classicinstall.ErrNotCurrent) && closeErr == nil {
		return false, nil
	}
	if promoteErr != nil || closeErr != nil {
		return false, errGenericOrder
	}
	return true, nil
}

func classicInstallPath(config genericACMEConfig) string {
	if config.InstallDirectory == "" {
		return ""
	}
	return filepath.Join(config.InstallDirectory, "current.json")
}
