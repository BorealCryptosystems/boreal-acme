// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"time"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/certificate"
	"github.com/BorealCryptosystems/boreal-acme/internal/subject"
)

// trustExport is diagnostic metadata for comparing the CLI's accepted view
// with the separately developed Boreal Chromium trust state. It contains
// no authenticated subtree proof and must never bootstrap browser trust.
type trustExport struct {
	FormatVersion   int       `json:"formatVersion"`
	Domain          string    `json:"domain"`
	CAID            string    `json:"caID"`
	LandmarkID      string    `json:"landmarkID"`
	LandmarkGroupID string    `json:"landmarkGroupID"`
	LogNumber       uint16    `json:"logNumber"`
	LandmarkNumber  uint64    `json:"landmarkNumber"`
	ExpiresAt       time.Time `json:"expiresAt"`
	PolicyVersion   uint64    `json:"policyVersion"`
	PolicyDigest    string    `json:"policyDigest"`
}

func (w *workflow) exportTrust(ctx context.Context) (trustExport, error) {
	active, exists, err := w.state.LoadActive()
	if err != nil || !exists {
		return trustExport{}, errWorkflow
	}
	keyPEM, err := w.state.ReadArtifact(active.SubjectArtifact)
	if err != nil {
		return trustExport{}, err
	}
	defer clear(keyPEM)
	signer, err := subject.Parse(keyPEM)
	if err != nil {
		return trustExport{}, err
	}
	primaryPEM, err := w.state.ReadArtifact(active.PrimaryArtifact)
	if err != nil {
		return trustExport{}, err
	}
	caID, err := w.currentCAID()
	if err != nil {
		return trustExport{}, err
	}
	prior, err := w.verify.Standalone(ctx, ca.MTCBundle{
		PEM: primaryPEM, AnchorID: caID,
	}, signer)
	if err != nil || prior.Serial != active.Serial ||
		prior.TBSDigest != active.TBSDigest ||
		prior.PolicyDigest != active.PolicyDigest ||
		prior.LogNumber != active.LogNumber || prior.Index != active.Index {
		return trustExport{}, errWorkflow
	}
	subtree, err := w.verify.Distribution.FetchTrustedSubtree(ctx, active.Index)
	if err != nil {
		return trustExport{}, err
	}
	number, expiry, err := subtree.Landmark()
	if err != nil || !expiry.After(time.Now()) {
		return trustExport{}, errWorkflow
	}
	checked, err := subtree.VerifyStandalone(prior.Leaf.Raw)
	if err != nil || checked.SerialNumber.Cmp(prior.Leaf.SerialNumber) != 0 ||
		!bytes.Equal(checked.RawTBSCertificate,
			prior.Leaf.RawTBSCertificate) {
		return trustExport{}, errWorkflow
	}
	trust, err := subtree.CurrentTrust()
	if err != nil || trust.Revocation != certificate.RevocationCRLRequired ||
		len(trust.CRLDER) == 0 {
		return trustExport{}, errWorkflow
	}
	crl, err := x509.ParseRevocationList(trust.CRLDER)
	if err != nil || crl.ThisUpdate.After(time.Now()) ||
		!crl.NextUpdate.After(time.Now()) {
		return trustExport{}, errWorkflow
	}
	landmarkID, err := certificate.LandmarkTrustAnchorID(caID,
		active.LogNumber, number)
	if err != nil {
		return trustExport{}, err
	}
	groupID, err := certificate.LandmarkGroupID(caID,
		active.LogNumber, number)
	if err != nil {
		return trustExport{}, err
	}
	snapshot, err := w.trust.Snapshot()
	if err != nil || hex.EncodeToString(snapshot.Digest[:]) != active.PolicyDigest {
		return trustExport{}, errWorkflow
	}
	result := trustExport{
		FormatVersion: 1, Domain: w.config.Domain,
		CAID:            base64.RawURLEncoding.EncodeToString(caID),
		LandmarkID:      base64.RawURLEncoding.EncodeToString(landmarkID),
		LandmarkGroupID: base64.RawURLEncoding.EncodeToString(groupID),
		LogNumber:       active.LogNumber, LandmarkNumber: number,
		ExpiresAt: expiry.UTC(), PolicyVersion: snapshot.Version,
		PolicyDigest: active.PolicyDigest,
	}
	if !validTrustExport(result, w.config.Domain) {
		return trustExport{}, errWorkflow
	}
	return result, nil
}

func validTrustExport(value trustExport, expectedDomain string) bool {
	if value.FormatVersion != 1 || value.Domain != expectedDomain ||
		value.LogNumber == 0 || value.LandmarkNumber == 0 ||
		!value.ExpiresAt.After(time.Now()) ||
		value.PolicyVersion == 0 || len(value.PolicyDigest) != 64 {
		return false
	}
	policyDigest, err := hex.DecodeString(value.PolicyDigest)
	if err != nil || len(policyDigest) != 32 ||
		hex.EncodeToString(policyDigest) != value.PolicyDigest {
		return false
	}
	ids := make([][]byte, 0, 3)
	for _, encoded := range []string{value.CAID, value.LandmarkID,
		value.LandmarkGroupID} {
		decoded, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil || len(decoded) == 0 ||
			base64.RawURLEncoding.EncodeToString(decoded) != encoded {
			return false
		}
		ids = append(ids, decoded)
	}
	if _, err := certificate.Name(ids[0]); err != nil {
		return false
	}
	expectedLandmark, err := certificate.LandmarkTrustAnchorID(ids[0],
		value.LogNumber, value.LandmarkNumber)
	if err != nil || !bytes.Equal(ids[1], expectedLandmark) {
		return false
	}
	expectedGroup, err := certificate.LandmarkGroupID(ids[0],
		value.LogNumber, value.LandmarkNumber)
	return err == nil && bytes.Equal(ids[2], expectedGroup)
}
