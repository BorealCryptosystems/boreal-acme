// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/boreal-acme/internal/account"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/control"
	"github.com/BorealCryptosystems/boreal-acme/internal/dnsidentity"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtcverify"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
	"github.com/BorealCryptosystems/boreal-acme/internal/subject"
)

var errWorkflow = errors.New("MTC ACME workflow incomplete or inconsistent")
var errNoRelativeAlternative = errors.New("MTC certificate has no relative alternative")
var errRelativeUnavailable = errors.New("MTC relative alternatives are unavailable")
var errRelativeInvalid = errors.New("MTC relative alternatives failed verification")
var errRelativeAmbiguous = errors.New("more than one MTC relative alternative verified")
var errRelativeWaitPersistence = errors.New("MTC Retry-After could not be persisted; watcher requires operator action")
var errRetryAfterLimit = errors.New("MTC Retry-After exceeds configured automatic wait; operator action required at the stored time")
var errMTCAccountUnavailable = errors.New("MTC ACME account lookup unavailable")
var errMTCLocalTLSRoot = errors.New("MTC ACME TLS root unavailable or invalid; operator action required")
var errCertificateWaitPersistence = errors.New("MTC certificate read wait could not be persisted; operator action required")
var errMTCReadPermanent = errors.New("MTC ACME resource rejected; operator action required")

type workflow struct {
	config  config
	limits  durations
	state   *state.Store
	trust   *truststate.Store
	acme    *ca.ACMEClient
	flow    acmeflow.Flow
	verify  mtcverify.Verifier
	control control.Client
}

func openWorkflow(config config, limits durations) (*workflow, error) {
	root, err := readOwnerFile(config.CARoot, 1<<20)
	if err != nil {
		return nil, errMTCLocalTLSRoot
	}
	clear(root)
	store, err := state.Open(config.StateDirectory)
	if err != nil {
		return nil, err
	}
	trust, err := truststate.Open(config.TrustConfig,
		config.TrustAnchor, config.TrustIdentity, config.MaxPolicyBytes)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	result := &workflow{config: config, limits: limits,
		state: store, trust: trust,
		control: control.Client{
			SocketPath: config.ControlSocket, Timeout: limits.control,
		},
	}
	result.verify = localVerifier(config, limits, trust)
	snapshot, err := trust.Snapshot()
	if err != nil {
		_ = result.close()
		return nil, fmt.Errorf("public trust is not bootstrapped: %w", err)
	}
	policy, _, err := transport.DecodePublicTrustPolicyV2(snapshot.Payload,
		time.Now().UTC(), config.MaxPolicyBytes)
	if err != nil || policy.PolicyVersion != snapshot.Version ||
		policy.Purpose != x509.ExtKeyUsageServerAuth ||
		(policy.DNSName != "" &&
			!dnsidentity.EqualResponseName(policy.DNSName, config.Domain)) {
		_ = result.close()
		return nil, errWorkflow
	}
	active, found, err := store.LoadActive()
	if err != nil || found && active.PolicyDigest != hex.EncodeToString(snapshot.Digest[:]) {
		_ = result.close()
		return nil, errWorkflow
	}
	return result, nil
}

func (w *workflow) close() error {
	return errors.Join(w.trust.Close(), w.state.Close())
}

func (w *workflow) connectAccount(ctx context.Context, pending *state.PendingOrder,
	active *state.Receipt,
) (result error) {
	if ctx == nil || ctx.Err() != nil {
		return errWorkflow
	}
	path, err := w.state.AccountDirectory(false)
	if err != nil {
		return errMTCAccount
	}
	accountStore, err := genericstate.OpenMTCAccount(path)
	if err != nil {
		return errMTCAccount
	}
	defer func() { result = errors.Join(result, accountStore.Close()) }()
	encoded, err := accountStore.ReadKey()
	if err != nil {
		return errMTCAccount
	}
	defer clear(encoded)
	record, err := accountStore.ReadRecord()
	if err != nil || validateMTCAccountPreflight(w.config, encoded, record,
		pending, active) != nil {
		return errMTCAccount
	}
	key, err := account.Parse(encoded)
	if err != nil {
		return errMTCAccount
	}
	roots, err := genericACMERoots(w.config.CARoot)
	if err != nil {
		return errMTCLocalTLSRoot
	}
	w.acme, err = ca.NewGenericACMEClientWithContext(ctx, ca.GenericACMEClientConfig{
		DirectoryURL:   w.config.DirectoryURL,
		AccountKey:     key,
		AllowedOrigins: w.config.AllowedOrigins,
		RootCAs:        roots,
		Timeout:        w.limits.acme,
	})
	if err != nil || w.acme == nil {
		return mtcAccountUnavailable(ctx)
	}
	accountResponse, err := w.acme.RecoverExistingACMEAccountContext(ctx)
	if err != nil {
		return classifyMTCAccountRecoveryError(ctx, err)
	}
	if accountResponse == nil ||
		accountResponse.Status != acme.StatusValid ||
		w.acme.AccountURL() != record.AccountURL {
		return errMTCAccount
	}
	w.flow = acmeflow.Flow{
		DirectoryURL: w.config.DirectoryURL, Domain: w.config.Domain,
		AllowedOrigins: w.config.AllowedOrigins,
		ACME:           w.acme, Control: w.control,
		MaxOrderBytes:      w.config.MaxOrderBytes,
		ChallengeLifetime:  w.limits.challenge,
		PollInterval:       w.limits.poll,
		ChallengeStatus:    w.challengeActivationStatus,
		BeforeChallenge:    w.beforeChallengeActivation,
		ReconcileChallenge: w.reconcileChallengeActivation,
	}
	return nil
}

func mtcAccountUnavailable(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return errors.Join(errMTCAccountUnavailable, ctx.Err())
	}
	return errMTCAccountUnavailable
}

func classifyMTCAccountRecoveryError(ctx context.Context, err error) error {
	var problem *ca.GenericACMEProblemError
	if errors.As(err, &problem) && problem != nil {
		if (problem.HTTPStatus == 400 || problem.HTTPStatus == 404) &&
			problem.Type == "urn:ietf:params:acme:error:accountDoesNotExist" ||
			(problem.HTTPStatus == 401 || problem.HTTPStatus == 403) &&
				problem.Type == "urn:ietf:params:acme:error:unauthorized" ||
			problem.HTTPStatus == 403 &&
				problem.Type == "urn:ietf:params:acme:error:userActionRequired" {
			if problem.HTTPStatus == 403 && problem.TermsURL != "" &&
				problem.InstanceURL != "" {
				return errors.Join(errMTCAccount, &genericACMEUserActionError{
					TermsURL: problem.TermsURL, InstanceURL: problem.InstanceURL,
				})
			}
			return errMTCAccount
		}
	}
	return mtcAccountUnavailable(ctx)
}

// validateMTCAccountPreflight is deliberately local: tests can prove that a
// valid durable account passes and bad state is refused before network use.
func validateMTCAccountPreflight(config config, encoded []byte,
	record genericstate.Record, pending *state.PendingOrder,
	active *state.Receipt,
) error {
	if len(encoded) == 0 || record.Phase != genericstate.Active ||
		record.DirectoryURL != config.DirectoryURL ||
		record.KeyDigest != genericstate.DigestKey(encoded) ||
		!acmeflow.ValidApprovedResourceURL(config.DirectoryURL,
			config.AllowedOrigins, record.AccountURL) {
		return errMTCAccount
	}
	if pending != nil && (pending.DirectoryURL != record.DirectoryURL ||
		pending.AccountURL != record.AccountURL) {
		return errMTCAccount
	}
	if active != nil && (active.DirectoryURL != record.DirectoryURL ||
		active.AccountURL != record.AccountURL) {
		return errMTCAccount
	}
	return nil
}

func (w *workflow) issue(ctx context.Context,
	operation string, confirmFinalize bool,
) (result state.Receipt, resultErr error) {
	var createdSubject, createdCSR string
	defer func() {
		if resultErr != nil && (createdSubject != "" || createdCSR != "") {
			resultErr = errors.Join(resultErr,
				w.state.PruneUnreferencedIssueArtifacts(createdSubject, createdCSR))
		}
	}()
	if operation != "issue" && operation != "renew" &&
		operation != "rekey" {
		return state.Receipt{}, errWorkflow
	}
	pending, hasPending, err := w.state.LoadPending()
	if err != nil {
		return state.Receipt{}, err
	}
	if confirmFinalize && !hasPending {
		return state.Receipt{}, errWorkflow
	}
	_, hasCreation, err := w.state.LoadCreation()
	if err != nil {
		return state.Receipt{}, err
	}
	if hasCreation {
		if !hasPending {
			return state.Receipt{}, acmeflow.ErrOrderCreationUncertain
		}
		if err := w.state.ResolveCreationWithPending(); err != nil {
			return state.Receipt{}, err
		}
	}
	active, hasActive, err := w.state.LoadActive()
	if err != nil {
		return state.Receipt{}, err
	}
	intent, hasIntent, err := w.state.LoadIntent()
	if err != nil || hasIntent && intent.Standalone == nil {
		return state.Receipt{}, errWorkflow
	}
	if hasPending && pending.Operation != operation {
		return state.Receipt{}, errWorkflow
	}
	if hasPending && hasActive && !hasIntent &&
		pending.OrderURL == active.OrderURL {
		id, err := operationID()
		if err != nil {
			return state.Receipt{}, err
		}
		response, err := w.control.Do(ctx, control.Request{
			Version: control.Version, OperationID: id,
			Operation: "status",
		})
		if err != nil || !acknowledged(response, active.Stage,
			active.Serial, active.TBSDigest, active.LandmarkID) ||
			response.Generation != active.ServerGeneration ||
			pending.SubjectArtifact != active.SubjectArtifact ||
			pending.AccountURL != active.AccountURL {
			return state.Receipt{}, errWorkflow
		}
		if err := w.state.ClearPending(pending.OrderURL); err != nil {
			return state.Receipt{}, err
		}
		return active, nil
	}
	if hasPending && hasActive && pending.AccountURL != active.AccountURL {
		return state.Receipt{}, errWorkflow
	}
	if operation != "issue" && !hasActive {
		return state.Receipt{}, errWorkflow
	}
	if operation != "issue" && hasPending &&
		(pending.PreviousSerial != active.Serial ||
			pending.PreviousSubjectArtifact != active.SubjectArtifact ||
			pending.PreviousPrimaryArtifact != active.PrimaryArtifact) {
		return state.Receipt{}, errWorkflow
	}
	var pendingPtr *state.PendingOrder
	var activePtr *state.Receipt
	if hasPending {
		pendingPtr = &pending
	} else if hasActive {
		activePtr = &active
	}
	if err := w.connectAccount(ctx, pendingPtr, activePtr); err != nil {
		return state.Receipt{}, err
	}
	var keyPEM []byte
	var signer crypto.Signer
	var subjectArtifact string
	if hasPending {
		subjectArtifact = pending.SubjectArtifact
		keyPEM, err = w.state.ReadArtifact(subjectArtifact)
		if err != nil {
			return state.Receipt{}, err
		}
		signer, err = subject.Parse(keyPEM)
	} else if operation == "renew" {
		subjectArtifact = active.SubjectArtifact
		keyPEM, err = w.state.ReadArtifact(subjectArtifact)
		if err == nil {
			signer, err = subject.Parse(keyPEM)
		}
	} else {
		keyPEM, _, err = subject.Generate(w.config.Domain)
		if err == nil {
			signer, err = subject.Parse(keyPEM)
		}
		if err == nil {
			subjectArtifact, err = w.state.PutArtifact("subject", keyPEM)
			createdSubject = subjectArtifact
		}
	}
	if keyPEM != nil {
		defer clear(keyPEM)
	}
	if err != nil {
		return state.Receipt{}, err
	}
	var csr *x509.CertificateRequest
	var csrArtifact string
	if hasPending {
		csrArtifact = pending.CSRArtifact
		csrDER, readErr := w.state.ReadArtifact(csrArtifact)
		if readErr != nil {
			return state.Receipt{}, readErr
		}
		defer clear(csrDER)
		csr, err = x509.ParseCertificateRequest(csrDER)
		publicDER, publicErr := x509.MarshalPKIXPublicKey(signer.Public())
		if err != nil || publicErr != nil || csr.CheckSignature() != nil ||
			!bytes.Equal(csr.RawSubjectPublicKeyInfo, publicDER) {
			return state.Receipt{}, errWorkflow
		}
	} else {
		csr, err = subject.Request(signer, w.config.Domain)
		if err != nil {
			return state.Receipt{}, err
		}
		csrArtifact, err = w.state.PutArtifact("csr", csr.Raw)
		if err != nil {
			return state.Receipt{}, err
		}
		createdCSR = csrArtifact
	}
	// Persist the start of verification even if newOrder completes after expiry.
	startedAt := time.Now().UTC().Format(time.RFC3339)
	if operation != "issue" {
		previousKey, err := w.state.ReadArtifact(active.SubjectArtifact)
		if err != nil {
			return state.Receipt{}, err
		}
		defer clear(previousKey)
		oldSigner, err := subject.Parse(previousKey)
		if err != nil {
			return state.Receipt{}, err
		}
		previousPEM, err := w.state.ReadArtifact(active.PrimaryArtifact)
		if err != nil {
			return state.Receipt{}, err
		}
		caID, err := w.currentCAID()
		if err != nil {
			return state.Receipt{}, err
		}
		bundle := ca.MTCBundle{PEM: previousPEM, AnchorID: caID}
		var previous mtcverify.Issuance
		if hasPending {
			started, parseErr := time.Parse(time.RFC3339, pending.CreatedAt)
			if parseErr != nil {
				return state.Receipt{}, errWorkflow
			}
			previous, err = w.verify.Predecessor(ctx, bundle, oldSigner, started)
		} else {
			previous, err = w.verify.Standalone(ctx, bundle, oldSigner)
		}
		if err != nil || previous.Serial != active.Serial ||
			previous.TBSDigest != active.TBSDigest ||
			previous.PolicyDigest != active.PolicyDigest ||
			previous.LogNumber != active.LogNumber ||
			previous.Index != active.Index || previous.Leaf == nil {
			return state.Receipt{}, errWorkflow
		}
		w.flow.PreviousCertificate = previous.Leaf
		if hasPending && !pendingMatchesPrevious(pending.Replaces, previous.Leaf) {
			return state.Receipt{}, errWorkflow
		}
		if w.config.MTCLifecycle == "bigfoot-v1" {
			directory, directoryErr := w.acme.GetDirectory()
			if directoryErr != nil || directory == nil || directory.Meta == nil ||
				!supportsBigfootMTCLifecycle(directory.Meta.BigfootMTCLifecycle,
					operation) {
				return state.Receipt{}, errWorkflow
			}
			w.flow.Finalize = func(orderURL, endpoint string,
				request *x509.CertificateRequest,
			) error {
				return w.acme.FinalizeMTCLifecycleOrderWithLifetime(
					endpoint, orderURL, operation, request,
					previous.Leaf.Raw, oldSigner, caID,
					w.config.MaxProofBytes,
					w.config.MaxProofHeaderBytes, w.limits.proof)
			}
		}
	}
	w.flow.BeforeFinalize = func(orderURL, endpoint string,
		request *x509.CertificateRequest,
	) error {
		return prepareFinalize(w.state, confirmFinalize, w.acme.AccountURL(),
			orderURL, endpoint, csrArtifact, csr.Raw, request)
	}
	w.flow.AfterValid = func(orderURL string, request *x509.CertificateRequest) error {
		if request == nil || !bytes.Equal(request.Raw, csr.Raw) {
			return acmeflow.ErrFinalizeUncertain
		}
		return w.state.ClearFinalizeForValidOrder(orderURL, csrArtifact)
	}
	var orderURL, certificateURL string
	var previousSerial, previousSubject, previousPrimary string
	if operation != "issue" {
		previousSerial = active.Serial
		previousSubject = active.SubjectArtifact
		previousPrimary = active.PrimaryArtifact
	}
	if hasPending {
		if !slices.Equal(pending.AllowedOrigins, w.config.AllowedOrigins) {
			return state.Receipt{}, errWorkflow
		}
		w.flow.ExpectedReplaces = pending.Replaces
		orderURL = pending.OrderURL
		certificateURL, err = w.flow.ResumeAndFinalize(ctx, csr, orderURL)
	} else {
		csrHash := sha256.Sum256(csr.Raw)
		w.flow.BeforeOrder = func(replaces string, request []byte) error {
			requestHash := sha256.Sum256(request)
			return w.state.SaveCreation(state.CreationIntent{
				FormatVersion:           state.FormatVersion,
				Operation:               operation,
				DirectoryURL:            w.config.DirectoryURL,
				AllowedOrigins:          slices.Clone(w.config.AllowedOrigins),
				AccountURL:              w.acme.AccountURL(),
				SubjectArtifact:         subjectArtifact,
				CSRArtifact:             csrArtifact,
				PreviousSerial:          previousSerial,
				PreviousSubjectArtifact: previousSubject,
				PreviousPrimaryArtifact: previousPrimary,
				Replaces:                replaces,
				CSRDigest:               hex.EncodeToString(csrHash[:]),
				RequestDigest:           hex.EncodeToString(requestHash[:]),
				CreatedAt:               startedAt,
			})
		}
		w.flow.OnKnownOrder = w.state.SaveKnownCreationOrderURL
		w.flow.OnOrder = func(created string) error {
			orderURL = created
			if err := w.state.SavePending(state.PendingOrder{
				FormatVersion: state.FormatVersion, Operation: operation,
				DirectoryURL:   w.config.DirectoryURL,
				AllowedOrigins: slices.Clone(w.config.AllowedOrigins),
				AccountURL:     w.acme.AccountURL(), OrderURL: created,
				SubjectArtifact:         subjectArtifact,
				CSRArtifact:             csrArtifact,
				PreviousSerial:          previousSerial,
				PreviousSubjectArtifact: previousSubject,
				PreviousPrimaryArtifact: previousPrimary,
				Replaces:                w.flow.LastReplaces,
				CreatedAt:               startedAt,
			}); err != nil {
				return err
			}
			return w.state.ResolveCreationWithPending()
		}
		orderURL, certificateURL, err = w.flow.CreateAndFinalize(ctx, csr)
	}
	if err != nil {
		return state.Receipt{}, err
	}
	bundle, _, err := w.fetchStandaloneAfterWait(ctx, orderURL, certificateURL)
	if err != nil {
		return state.Receipt{}, err
	}
	verified, err := w.verify.Standalone(ctx, bundle, signer)
	if err != nil {
		return state.Receipt{}, err
	}
	alternateURLs := usableAlternateURLs(bundle)
	primaryArtifact, err := w.state.PutArtifact("standalone",
		verified.StandalonePEM)
	if err != nil {
		return state.Receipt{}, err
	}
	if !hasIntent {
		id, err := operationID()
		if err != nil {
			return state.Receipt{}, err
		}
		intent = state.InstallIntent{FormatVersion: state.FormatVersion,
			Standalone: &state.StandaloneIntent{
				OperationID: id, OrderURL: orderURL,
				CertificateURL:  certificateURL,
				AlternateURLs:   slices.Clone(alternateURLs),
				SubjectArtifact: subjectArtifact,
				PrimaryArtifact: primaryArtifact,
				PolicyDigest:    verified.PolicyDigest,
				Serial:          verified.Serial, TBSDigest: verified.TBSDigest,
			},
		}
		if err := w.state.SaveIntent(intent); err != nil {
			return state.Receipt{}, err
		}
	}
	first := intent.Standalone
	if first.OrderURL != orderURL || first.CertificateURL != certificateURL ||
		first.SubjectArtifact != subjectArtifact ||
		first.PrimaryArtifact != primaryArtifact ||
		first.PolicyDigest != verified.PolicyDigest ||
		first.Serial != verified.Serial ||
		first.TBSDigest != verified.TBSDigest ||
		!slices.Equal(first.AlternateURLs, alternateURLs) {
		return state.Receipt{}, errWorkflow
	}
	response, err := w.control.Do(ctx, control.Request{
		Version: control.Version, OperationID: first.OperationID,
		Operation:         "installStandalone",
		PrivateKey:        encodeControlBytes(keyPEM),
		Standalone:        encodeControlBytes(verified.StandalonePEM),
		PolicyDigest:      verified.PolicyDigest,
		ExpectedSerial:    verified.Serial,
		ExpectedTBSDigest: verified.TBSDigest,
	})
	if err != nil || !acknowledged(response, state.Standalone,
		verified.Serial, verified.TBSDigest, "") {
		return state.Receipt{}, errWorkflow
	}
	receipt := state.Receipt{
		FormatVersion: state.FormatVersion, Stage: state.Standalone,
		LogNumber: verified.LogNumber, Index: verified.Index,
		Serial: verified.Serial, TBSDigest: verified.TBSDigest,
		PolicyDigest:   verified.PolicyDigest,
		DirectoryURL:   w.config.DirectoryURL,
		AllowedOrigins: slices.Clone(w.config.AllowedOrigins),
		AccountURL:     w.acme.AccountURL(),
		OrderURL:       orderURL, CertificateURL: certificateURL,
		AlternateURLs:    slices.Clone(alternateURLs),
		SubjectArtifact:  subjectArtifact,
		PrimaryArtifact:  primaryArtifact,
		ServerGeneration: response.Generation,
		UpdatedAt:        time.Now().UTC().Format(time.RFC3339),
	}
	if hasActive && active.Index == receipt.Index &&
		active.ServerGeneration == receipt.ServerGeneration &&
		active.Stage == state.Standalone &&
		active.Serial == receipt.Serial &&
		active.TBSDigest == receipt.TBSDigest &&
		active.PolicyDigest == receipt.PolicyDigest &&
		active.OrderURL == receipt.OrderURL &&
		active.CertificateURL == receipt.CertificateURL &&
		slices.Equal(active.AllowedOrigins, receipt.AllowedOrigins) &&
		slices.Equal(active.AlternateURLs, receipt.AlternateURLs) &&
		active.SubjectArtifact == receipt.SubjectArtifact &&
		active.PrimaryArtifact == receipt.PrimaryArtifact {
		receipt = active
	} else if err := w.state.SaveActive(receipt); err != nil {
		return state.Receipt{}, err
	}
	if err := w.state.ClearIntent(first.OperationID); err != nil {
		return state.Receipt{}, err
	}
	if err := w.state.ClearPending(orderURL); err != nil {
		return state.Receipt{}, err
	}
	return receipt, nil
}

func pendingMatchesPrevious(replaces string, previous *x509.Certificate) bool {
	if replaces == "" {
		return true
	}
	identifier, err := acme.ARIIdentifier(previous)
	return err == nil && replaces == identifier
}

// Malformed optional links leave a verified standalone usable, without any
// candidate that could be signed as a future ACME resource request.
func usableAlternateURLs(bundle ca.MTCBundle) []string {
	if bundle.AlternateError != nil {
		return nil
	}
	return slices.Clone(bundle.AlternateURLs)
}

func (w *workflow) currentCAID() ([]byte, error) {
	snapshot, err := w.trust.Snapshot()
	if err != nil {
		return nil, err
	}
	_, trust, err := transport.DecodePublicTrustPolicyV2(snapshot.Payload,
		time.Now().UTC(), w.config.MaxPolicyBytes)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(trust.CAID), nil
}

func (w *workflow) fetchStandaloneAfterWait(ctx context.Context,
	orderURL, certificateURL string,
) (ca.MTCBundle, time.Duration, error) {
	remaining, pending, err := w.state.LoadCertificateWait(orderURL, certificateURL)
	if err != nil {
		return ca.MTCBundle{}, 0, errCertificateWaitPersistence
	}
	if pending {
		wait, exists, readErr := w.state.ReadCertificateWait()
		if readErr != nil || !exists {
			return ca.MTCBundle{}, 0, errCertificateWaitPersistence
		}
		if wait.RequiresOperator {
			return ca.MTCBundle{}, remaining, errRetryAfterLimit
		}
		return ca.MTCBundle{}, remaining, acmeflow.ErrCertificatePending
	}
	w.flow.OnCertificatePending = func(observedURL string, retry time.Duration) error {
		return w.persistPendingCertificateWait(orderURL, certificateURL,
			observedURL, retry)
	}
	bundle, err := w.flow.FetchStandalone(ctx, certificateURL,
		w.config.MaxBundleBytes)
	if errors.Is(err, acmeflow.ErrCertificatePending) {
		remaining, pending, loadErr := w.state.LoadCertificateWait(
			orderURL, certificateURL)
		if loadErr != nil || !pending {
			return ca.MTCBundle{}, 0, errCertificateWaitPersistence
		}
		wait, exists, readErr := w.state.ReadCertificateWait()
		if readErr != nil || !exists {
			return ca.MTCBundle{}, 0, errCertificateWaitPersistence
		}
		if wait.RequiresOperator {
			return ca.MTCBundle{}, remaining, errRetryAfterLimit
		}
		return ca.MTCBundle{}, remaining, err
	}
	var read *acmeflow.ReadHTTPError
	if errors.As(err, &read) && read.Temporary {
		retry := read.RetryAfter
		if retry <= 0 {
			retry = w.limits.retry
		}
		if retry <= 0 || w.recordCertificateWait(orderURL,
			certificateURL, retry) != nil {
			return ca.MTCBundle{}, 0, errCertificateWaitPersistence
		}
		remaining, pending, loadErr := w.state.LoadCertificateWait(orderURL,
			certificateURL)
		if loadErr != nil || !pending {
			return ca.MTCBundle{}, 0, errCertificateWaitPersistence
		}
		if retry > w.limits.maxRetryAfter {
			return ca.MTCBundle{}, remaining, errRetryAfterLimit
		}
		return ca.MTCBundle{}, remaining, read
	}
	return bundle, 0, err
}

func (w *workflow) persistPendingCertificateWait(orderURL, certificateURL,
	observedURL string, retry time.Duration,
) error {
	if observedURL != certificateURL || retry <= 0 ||
		w.recordCertificateWait(orderURL, certificateURL, retry) != nil {
		return errCertificateWaitPersistence
	}
	return nil
}

func (w *workflow) recordCertificateWait(orderURL, certificateURL string,
	retry time.Duration,
) error {
	if w == nil || w.state == nil || w.limits.maxRetryAfter <= 0 || retry <= 0 {
		return errWorkflow
	}
	notBefore := time.Now().UTC().Add(retry).Truncate(time.Second).Add(time.Second)
	return w.state.SaveCertificateWait(state.CertificateWait{
		FormatVersion:    state.FormatVersion,
		OrderURL:         orderURL,
		CertificateURL:   certificateURL,
		NotBefore:        notBefore.Format(time.RFC3339),
		RequiresOperator: retry > w.limits.maxRetryAfter,
	})
}

// encodeControlBytes uses the canonical unpadded base64url form required by
// the independent server's local control protocol.
func encodeControlBytes(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}

func operationID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}

func acknowledged(response control.Response, stage state.Stage,
	serial, tbs, landmark string,
) bool {
	if response.Code != "ok" || response.Stage != string(stage) ||
		response.Serial != serial || response.TBSDigest != tbs ||
		len(response.Generation) != 64 {
		return false
	}
	for _, digit := range response.Generation {
		if digit < '0' || digit > '9' {
			if digit < 'a' || digit > 'f' {
				return false
			}
		}
	}
	if stage == state.Relative {
		return response.LandmarkID == landmark
	}
	return response.LandmarkID == ""
}

func localVerifier(config config, limits durations, trust *truststate.Store) mtcverify.Verifier {
	return mtcverify.Verifier{
		State: trust, Domain: config.Domain,
		MaxPolicy: config.MaxPolicyBytes,
		Distribution: transport.PublicDistributionClient{
			State: trust, Timeout: limits.distribution,
			MaxPolicyBytes:      config.MaxPolicyBytes,
			MaxCheckpointBytes:  config.MaxCheckpointBytes,
			MaxLandmarkBytes:    config.MaxLandmarkBytes,
			MaxActiveLandmarks:  config.MaxActiveLandmarks,
			MaxTileRequests:     config.MaxTileRequests,
			MaxEntryBundleBytes: config.MaxEntryBytes,
			MaxCheckpointAge:    limits.checkpointAge,
			MaxFutureSkew:       limits.futureSkew,
		},
	}
}
