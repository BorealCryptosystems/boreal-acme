// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/dnsidentity"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/transport"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/truststate"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtcverify"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
	"github.com/BorealCryptosystems/boreal-acme/internal/subject"
)

func updateLocalTrust(ctx context.Context, args []string) (result error) {
	path, file, pin, version, err := parseTrustBootstrapArgs(args)
	if err != nil {
		return err
	}
	config, limits, err := loadConfig(path)
	if err != nil {
		return err
	}
	if !existingPrivateTrustFile(config.TrustConfig) || !existingPrivateTrustFile(config.TrustAnchor) {
		return truststate.ErrState
	}
	payload, digest, err := readPinnedTrustPolicy(file, pin, config.MaxPolicyBytes)
	if err != nil {
		return err
	}
	defer clear(payload)
	op, cancel := context.WithTimeout(ctx, limits.operation)
	defer cancel()
	store, err := state.Open(config.StateDirectory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, store.Close()) }()
	trust, err := truststate.Open(config.TrustConfig, config.TrustAnchor, config.TrustIdentity, config.MaxPolicyBytes)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, trust.Close()) }()
	w := workflow{config: config, limits: limits, state: store, trust: trust, verify: localVerifier(config, limits, trust)}
	return w.applyLocalPolicy(op, payload, digest, version)
}

func (w *workflow) applyLocalPolicy(ctx context.Context, payload []byte, digest [32]byte, version uint64) error {
	validate := transport.ValidatePublicTrustPolicyForIdentity(w.config.TrustIdentity, version, w.config.MaxPolicyBytes)
	if ctx.Err() != nil || sha256.Sum256(payload) != digest || validate(payload) != nil {
		return errWorkflow
	}
	policy, _, err := transport.DecodePublicTrustPolicyV2(payload, time.Now().UTC(), w.config.MaxPolicyBytes)
	if err != nil || policy.Purpose != x509.ExtKeyUsageServerAuth ||
		policy.DNSName != "" && !dnsidentity.EqualResponseName(policy.DNSName, w.config.Domain) {
		return errWorkflow
	}
	if _, ok, err := w.state.LoadCreation(); err != nil || ok {
		return errWorkflow
	}
	if _, ok, err := w.state.LoadPending(); err != nil || ok {
		return errWorkflow
	}
	if _, ok, err := w.state.LoadFinalize(); err != nil || ok {
		return errWorkflow
	}
	if _, ok, err := w.state.LoadIntent(); err != nil || ok {
		return errWorkflow
	}
	active, found, err := w.state.LoadActive()
	if err != nil {
		return err
	}
	if found && (active.DirectoryURL != w.config.DirectoryURL || !slices.Equal(active.AllowedOrigins, w.config.AllowedOrigins)) {
		return errWorkflow
	}
	current, readErr := w.trust.Snapshot()
	if readErr != nil {
		if _, _, err := w.trust.Checkpoint(); err != nil {
			return err
		}
	}
	if readErr == nil && (version < current.Version || version == current.Version && current.Digest != digest) {
		return truststate.ErrRollback
	}
	// A replay after a split anchor/config write must go through the trust store's
	// authenticated update. Never bootstrap or restore an older trust store.
	var floor truststate.CRLHighWater
	if found && readErr == nil && version > current.Version {
		floor, err = w.preflightPolicy(ctx, active, payload, digest, version, validate)
		if err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := w.trust.ApplyAuthenticated(version, payload, validate); err != nil {
		return err
	}
	if floor.PolicyVersion != 0 {
		// Pin the authenticated preflight CRL before a second network read.
		if err := w.trust.AdvancePublicCRL(floor); err != nil {
			return err
		}
	}
	if !found {
		return nil
	}
	// Recheck against the real monotonic CRL and checkpoint stores. A failure
	// leaves the old receipt untouched and requires explicit authenticated replay.
	pin := hex.EncodeToString(digest[:])
	if err := w.verifyReceipt(ctx, w.verify, active, pin); err != nil {
		return err
	}
	return w.state.RebindPolicy(active, pin)
}

// Isolate candidate trust from durable state until the active signed
// representations have passed under the proposed policy.
func (w *workflow) preflightPolicy(ctx context.Context, active state.Receipt, payload []byte,
	digest [32]byte, version uint64, validate truststate.Validator) (floor truststate.CRLHighWater, result error) {
	dir, err := os.MkdirTemp(w.config.StateDirectory, ".policy-")
	if err != nil {
		return floor, err
	}
	config, anchor := filepath.Join(dir, "config"), filepath.Join(dir, "anchor")
	defer func() {
		for _, name := range []string{config, anchor, dir} {
			if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
				result = errors.Join(result, err)
			}
		}
	}()
	trial, err := truststate.Open(config, anchor, w.config.TrustIdentity, w.config.MaxPolicyBytes)
	if err != nil {
		return floor, err
	}
	defer func() { result = errors.Join(result, trial.Close()) }()
	if err := trial.Bootstrap(version, digest, payload, validate); err != nil {
		return floor, err
	}
	checkpoint, exists, err := w.trust.Checkpoint()
	if err != nil {
		return floor, err
	}
	if exists {
		if err := trial.AdvanceCheckpoint(checkpoint, nil); err != nil {
			return floor, err
		}
	}
	v := localVerifier(w.config, w.limits, trial)
	if err := w.verifyReceipt(ctx, v, active, hex.EncodeToString(digest[:])); err != nil {
		return floor, err
	}
	_, prior, err := w.trust.PublicSnapshot()
	if err != nil {
		return floor, err
	}
	_, next, err := trial.PublicSnapshot()
	if err != nil || next.Number < prior.Number || next.Number == prior.Number && next.DERHash != prior.DERHash {
		return floor, truststate.ErrRollback
	}
	return next, nil
}

func (w *workflow) verifyReceipt(ctx context.Context, v mtcverify.Verifier, active state.Receipt, pin string) error {
	key, err := w.state.ReadArtifact(active.SubjectArtifact)
	if err != nil {
		return err
	}
	defer clear(key)
	signer, err := subject.Parse(key)
	if err != nil {
		return err
	}
	primary, err := w.state.ReadArtifact(active.PrimaryArtifact)
	if err != nil {
		return err
	}
	verified, err := v.Standalone(ctx, ca.MTCBundle{PEM: primary}, signer)
	if err != nil || verified.PolicyDigest != pin || verified.Serial != active.Serial ||
		verified.TBSDigest != active.TBSDigest || verified.LogNumber != active.LogNumber || verified.Index != active.Index {
		return errWorkflow
	}
	if active.Stage == state.Relative {
		relative, err := w.state.ReadArtifact(active.RelativeArtifact)
		if err != nil {
			return err
		}
		checked, err := v.Relative(ctx, verified, ca.MTCBundle{PEM: relative}, signer)
		if err != nil || base64.RawURLEncoding.EncodeToString(checked.LandmarkID) != active.LandmarkID {
			return errWorkflow
		}
	}
	return ctx.Err()
}
