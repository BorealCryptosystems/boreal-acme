// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtcverify"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
	"github.com/BorealCryptosystems/boreal-acme/internal/subject"
)

func pinnedTestWorkflow(t *testing.T, d *distribution) (config, durations, string) {
	t.Helper()
	root := t.TempDir()
	requireSuccess(t, os.Chmod(root, 0700))
	cfg := sampleConfig(root)
	cfg.Domain = "example.test"
	requireSuccess(t, os.Mkdir(cfg.StateDirectory, 0700))
	requireSuccess(t, os.WriteFile(cfg.CARoot, []byte("unused for distribution"), 0600))
	payload, err := transport.EncodePublicTrustPolicyV2(d.policy, d.now, cfg.MaxPolicyBytes)
	requireSuccess(t, err)
	_, trust, err := transport.DecodePublicTrustPolicyV2(payload, d.now, cfg.MaxPolicyBytes)
	requireSuccess(t, err)
	cfg.TrustIdentity, err = certificate.TrustStateIdentity(trust)
	requireSuccess(t, err)
	db, err := truststate.Open(cfg.TrustConfig, cfg.TrustAnchor, cfg.TrustIdentity, cfg.MaxPolicyBytes)
	requireSuccess(t, err)
	requireSuccess(t, db.Bootstrap(1, sha256.Sum256(payload), payload,
		transport.ValidatePublicTrustPolicyForIdentity(cfg.TrustIdentity, 1, cfg.MaxPolicyBytes)))
	requireSuccess(t, db.Close())
	path := filepath.Join(root, "client.json")
	data, err := json.Marshal(cfg)
	requireSuccess(t, err)
	requireSuccess(t, os.WriteFile(path, data, 0600))
	cfg, limits, err := loadConfig(path)
	requireSuccess(t, err)
	return cfg, limits, path
}

func genericTestVerifier(t *testing.T, d *distribution) mtcverify.Verifier {
	t.Helper()
	p := d.policy
	crl, err := os.ReadFile(d.path)
	requireSuccess(t, err)
	policy := transport.GenericTrustPolicyV1{
		FormatVersion: 1, PolicyVersion: 1, AuthorityID: "example.test", ExpiresAt: p.ExpiresAt,
		Distribution: "none", CAID: p.CAID, LogNumber: 1, Mode: p.Mode, CAPublic: p.CAPublic,
		MinimumValid: 2, Cosigners: []transport.GenericPolicyCosigner{
			{ID: p.CAID, Role: "ca", Algorithm: "ML-DSA-44", Required: true, Public: p.CAPublic},
			{ID: p.MirrorID, Role: "mirror", Algorithm: "ML-DSA-44", Required: true, Public: p.MirrorPublic},
		},
		Revocation: "crl", CRLDER: crl, MaxCRLBytes: p.MaxCRLBytes, MaxCRLEntries: p.MaxCRLEntries,
		CACertificateDER: p.CACertificateDER, RootsDER: p.RootsDER, Purpose: p.Purpose,
		MaxChainCertificates: p.MaxChainCertificates, MaxChainBytes: p.MaxChainBytes,
		MaxNameWork: p.MaxNameWork, MaxPolicyWork: p.MaxPolicyWork, Limits: p.Limits,
	}
	payload, _, err := transport.EncodeGenericTrustPolicyV1(policy, d.now, 1<<20)
	requireSuccess(t, err)
	_, trust, err := transport.DecodeGenericTrustPolicyV1(payload, d.now, 1<<20)
	requireSuccess(t, err)
	id, err := certificate.GenericTrustStateIdentity(trust)
	requireSuccess(t, err)
	root := t.TempDir()
	db, err := truststate.Open(filepath.Join(root, "config"), filepath.Join(root, "anchor"), id, 1<<20)
	requireSuccess(t, err)
	t.Cleanup(func() { requireSuccess(t, db.Close()) })
	requireSuccess(t, db.Bootstrap(1, sha256.Sum256(payload), payload, transport.ValidateGenericTrustPolicyForIdentity(id, 1, 1<<20)))
	return mtcverify.Verifier{State: db, Generic: true, MaxPolicy: 1 << 20}
}

func TestExpiredMTCPredecessor(t *testing.T) {
	d := newDistribution(t)
	d.publish(t, 1, d.now.Add(time.Hour), false)
	cfg, limits, _ := pinnedTestWorkflow(t, d)
	w, err := openWorkflow(cfg, limits)
	requireSuccess(t, err)
	defer w.close()
	key, csr, err := subject.Generate(cfg.Domain)
	requireSuccess(t, err)
	defer clear(key)
	signer, err := subject.Parse(key)
	requireSuccess(t, err)
	expired := d.issue(t, csr, d.now.Add(-time.Minute))
	historical := d.now.Add(-10 * time.Minute)
	props, rest := pem.Decode(expired.PEM)
	block, chain := pem.Decode(rest)
	if props == nil || block == nil || len(block.Bytes) == 0 {
		t.Fatal("incomplete signed fixture")
	}
	block.Bytes[len(block.Bytes)-1] ^= 1
	modified := expired
	modified.PEM = append(pem.EncodeToMemory(props), pem.EncodeToMemory(block)...)
	modified.PEM = append(modified.PEM, chain...)
	ctx := t.Context()
	for _, v := range []mtcverify.Verifier{w.verify, genericTestVerifier(t, d)} {
		if _, err := v.StandaloneCSR(ctx, expired, csr); err == nil {
			t.Fatal("expired new issuance accepted")
		}
		if _, err := v.PredecessorCSR(ctx, modified, csr, historical); err == nil {
			t.Fatal("altered proof accepted")
		}
		prior, err := v.PredecessorCSR(ctx, expired, csr, historical)
		requireSuccess(t, err)
		if prior.Leaf == nil || !prior.Leaf.NotAfter.Before(d.now) {
			t.Fatal("wrong predecessor")
		}
		for _, at := range []time.Time{{}, d.now.Add(-time.Hour), prior.Leaf.NotAfter, d.now.Add(time.Hour)} {
			if _, err := v.PredecessorCSR(ctx, expired, csr, at); err == nil {
				t.Fatal("invalid historical time accepted")
			}
		}
	}
	if _, err := w.verify.Standalone(ctx, expired, signer); err == nil {
		t.Fatal("expired TLS credential accepted")
	}
	_, err = w.verify.Predecessor(ctx, expired, signer, historical)
	requireSuccess(t, err)
	d.publish(t, 2, d.now.Add(time.Hour), true)
	for _, v := range []mtcverify.Verifier{w.verify, genericTestVerifier(t, d)} {
		if _, err := v.PredecessorCSR(ctx, expired, csr, historical); err == nil {
			t.Fatal("current revocation bypassed")
		}
	}
}

func TestLocalPolicyUpdate(t *testing.T) {
	d := newDistribution(t)
	d.publish(t, 1, d.now.Add(time.Hour), false)
	cfg, limits, path := pinnedTestWorkflow(t, d)
	w, err := openWorkflow(cfg, limits)
	requireSuccess(t, err)
	ctx := t.Context()
	key, csr, err := subject.Generate(cfg.Domain)
	requireSuccess(t, err)
	defer clear(key)
	signer, err := subject.Parse(key)
	requireSuccess(t, err)
	bundle := d.issue(t, csr, d.now.Add(30*time.Minute))
	verified, err := w.verify.Standalone(ctx, bundle, signer)
	requireSuccess(t, err)
	primary, err := w.state.PutArtifact("standalone", bundle.PEM)
	requireSuccess(t, err)
	subjectName, err := w.state.PutArtifact("subject", key)
	requireSuccess(t, err)
	active := state.Receipt{
		FormatVersion: state.FormatVersion, Stage: state.Standalone, LogNumber: 1,
		Serial: verified.Serial, TBSDigest: verified.TBSDigest, PolicyDigest: verified.PolicyDigest,
		SubjectArtifact: subjectName, PrimaryArtifact: primary, DirectoryURL: cfg.DirectoryURL,
		AccountURL: "https://ca.example/account/1", OrderURL: "https://ca.example/order/1",
		CertificateURL: "https://ca.example/cert/1", UpdatedAt: d.now.Format(time.RFC3339),
		ServerGeneration: strings.Repeat("a", 64),
	}
	requireSuccess(t, w.state.SaveActive(active))
	schedule := scheduleRenewal(active, verified.Leaf, nil, state.RenewalSchedule{}, time.Now().UTC())
	requireSuccess(t, w.state.SaveRenewalSchedule(active, schedule))
	requireSuccess(t, w.close())
	w, err = openWorkflow(cfg, limits)
	requireSuccess(t, err)
	// No ACME account exists. A premature poll would fail to connect.
	var out bytes.Buffer
	requireSuccess(t, w.renewDue(ctx, &out))
	var cached renewalDecision
	requireSuccess(t, json.Unmarshal(out.Bytes(), &cached))
	if cached.NextCheck != schedule.NextCheck || cached.Renewed || cached.RenewAt != schedule.RenewAt {
		t.Fatal("cached decision lost on restart")
	}
	csrName, err := w.state.PutArtifact("csr", csr.Raw)
	requireSuccess(t, err)
	pending := state.PendingOrder{
		FormatVersion: state.FormatVersion, Operation: "renew",
		DirectoryURL: active.DirectoryURL, AccountURL: active.AccountURL, OrderURL: "https://ca.example/order/2",
		SubjectArtifact: subjectName, CSRArtifact: csrName, PreviousSerial: active.Serial,
		PreviousSubjectArtifact: subjectName, PreviousPrimaryArtifact: primary, CreatedAt: active.UpdatedAt,
	}
	requireSuccess(t, w.state.SavePending(pending))
	requireSuccess(t, w.close())
	policy := d.policy
	policy.PolicyVersion = 2
	payload, err := transport.EncodePublicTrustPolicyV2(policy, d.now, cfg.MaxPolicyBytes)
	requireSuccess(t, err)
	file := filepath.Join(filepath.Dir(path), "new-policy")
	requireSuccess(t, os.WriteFile(file, payload, 0600))
	digest := sha256.Sum256(payload)
	pin := hex.EncodeToString(digest[:])
	update := func(hash string) error {
		return runCLI(ctx, []string{"mtc", "update-trust", "--config", path, "--policy-file", file, "--policy-version", "2", "--policy-digest", hash}, io.Discard)
	}
	if update(pin) == nil {
		t.Fatal("policy changed during pending renewal")
	}
	w, err = openWorkflow(cfg, limits)
	requireSuccess(t, err)
	requireSuccess(t, w.state.ClearPending(pending.OrderURL))
	requireSuccess(t, w.close())
	if update(active.PolicyDigest) == nil {
		t.Fatal("incorrect pin accepted")
	}
	d.publish(t, 2, d.now.Add(time.Hour), true)
	if update(pin) == nil {
		t.Fatal("revoked issuance accepted")
	}
	w, err = openWorkflow(cfg, limits)
	requireSuccess(t, err)
	snapshot, err := w.trust.Snapshot()
	requireSuccess(t, err)
	if snapshot.Version != 1 {
		t.Fatal("failed preflight advanced policy")
	}
	requireSuccess(t, w.close())
	d.publish(t, 3, d.now.Add(time.Hour), false)
	requireSuccess(t, update(pin))
	requireSuccess(t, update(pin))
	w, err = openWorkflow(cfg, limits)
	requireSuccess(t, err)
	got, ok, err := w.state.LoadActive()
	requireSuccess(t, err)
	if !ok || got.PolicyDigest != pin || got.ServerGeneration != active.ServerGeneration || got.PrimaryArtifact != primary {
		t.Fatal("receipt not rebound to the same issuance")
	}
	if _, water, err := w.trust.PublicSnapshot(); err != nil || water.Number != 3 || water.PolicyVersion != 2 {
		t.Fatal("wrong revocation floor")
	}
	old, err := transport.EncodePublicTrustPolicyV2(d.policy, d.now, cfg.MaxPolicyBytes)
	requireSuccess(t, err)
	if w.applyLocalPolicy(ctx, old, sha256.Sum256(old), 1) == nil {
		t.Fatal("policy rollback accepted")
	}
	if _, found, err := w.state.LoadRenewalSchedule(got); err != nil || found {
		t.Fatal("old policy retained its ARI schedule")
	}
	// Interrupt between durable trust and the receipt write.
	policy.PolicyVersion = 3
	successor, err := transport.EncodePublicTrustPolicyV2(policy, d.now, cfg.MaxPolicyBytes)
	requireSuccess(t, err)
	requireSuccess(t, w.trust.ApplyAuthenticated(3, successor,
		transport.ValidatePublicTrustPolicyForIdentity(cfg.TrustIdentity, 3, cfg.MaxPolicyBytes)))
	requireSuccess(t, w.close())
	if stale, err := openWorkflow(cfg, limits); err == nil {
		stale.close()
		t.Fatal("accepted stale receipt after interrupted update")
	}
	requireSuccess(t, os.WriteFile(file, successor, 0600))
	hash := sha256.Sum256(successor)
	requireSuccess(t, runCLI(ctx, []string{"mtc", "update-trust", "--config", path, "--policy-file", file,
		"--policy-version", "3", "--policy-digest", hex.EncodeToString(hash[:])}, io.Discard))
	w, err = openWorkflow(cfg, limits)
	requireSuccess(t, err)
	requireSuccess(t, w.close())
}
