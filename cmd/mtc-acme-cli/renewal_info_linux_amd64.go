// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/x509"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/subject"
)

// renewalInfo verifies the active certificate before asking the selected
// ACME server for its public suggestion. It creates no order or credential.
func (w *workflow) renewalInfo(ctx context.Context) (*ca.ACMERenewalInfo, error) {
	leaf, err := w.verifiedRenewalLeaf(ctx)
	if err != nil {
		return nil, err
	}
	return w.acme.GetRenewalInfo(ctx, leaf)
}

func (w *workflow) verifiedRenewalLeaf(ctx context.Context) (*x509.Certificate, error) {
	active, exists, err := w.state.LoadActive()
	if err != nil || !exists {
		return nil, errWorkflow
	}
	if err := w.connectAccount(ctx, nil, &active); err != nil {
		return nil, err
	}
	keyPEM, err := w.state.ReadArtifact(active.SubjectArtifact)
	if err != nil {
		return nil, err
	}
	defer clear(keyPEM)
	signer, err := subject.Parse(keyPEM)
	if err != nil {
		return nil, err
	}
	primaryPEM, err := w.state.ReadArtifact(active.PrimaryArtifact)
	if err != nil {
		return nil, err
	}
	caID, err := w.currentCAID()
	if err != nil {
		return nil, err
	}
	verified, err := w.verify.Standalone(ctx, ca.MTCBundle{
		PEM: primaryPEM, AnchorID: caID,
	}, signer)
	if err != nil || verified.Serial != active.Serial ||
		verified.TBSDigest != active.TBSDigest ||
		verified.PolicyDigest != active.PolicyDigest ||
		verified.LogNumber != active.LogNumber ||
		verified.Index != active.Index || verified.Leaf == nil {
		return nil, errWorkflow
	}
	return verified.Leaf, nil
}
