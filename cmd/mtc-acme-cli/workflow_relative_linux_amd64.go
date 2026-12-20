// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/control"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtcverify"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
	"github.com/BorealCryptosystems/boreal-acme/internal/subject"
)

func (w *workflow) syncRelative(ctx context.Context) (state.Receipt,
	time.Duration, error,
) {
	active, exists, err := w.state.LoadActive()
	if err != nil || !exists {
		return state.Receipt{}, 0, errWorkflow
	}
	if active.Stage == state.Relative {
		intent, pending, err := w.state.LoadIntent()
		if err != nil || pending && intent.Relative == nil {
			return state.Receipt{}, 0, errWorkflow
		}
		id, err := operationID()
		if err != nil {
			return state.Receipt{}, 0, err
		}
		response, err := w.control.Do(ctx, control.Request{
			Version: control.Version, OperationID: id,
			Operation: "status",
		})
		if err != nil || !acknowledged(response, state.Relative,
			active.Serial, active.TBSDigest, active.LandmarkID) ||
			response.Generation != active.ServerGeneration {
			return state.Receipt{}, 0, errWorkflow
		}
		if pending {
			if err := w.state.ClearIntent(intent.Relative.OperationID); err != nil {
				return state.Receipt{}, 0, err
			}
		}
		return active, 0, nil
	}
	if active.Stage != state.Standalone || len(active.AlternateURLs) == 0 {
		return state.Receipt{}, 0, errNoRelativeAlternative
	}
	if _, exists, err := w.state.LoadPending(); err != nil || exists {
		return state.Receipt{}, 0, errWorkflow
	}
	if retry, pending, err := w.state.LoadRelativeWait(active); err != nil {
		return state.Receipt{}, 0, errRelativeWaitPersistence
	} else if pending {
		wait, exists, readErr := w.state.ReadRelativeWait()
		if readErr != nil || !exists {
			return state.Receipt{}, 0, errRelativeWaitPersistence
		}
		if wait.RequiresOperator {
			return state.Receipt{}, retry, errRetryAfterLimit
		}
		return active, retry, nil
	}
	if err := w.connectAccount(ctx, nil, &active); err != nil {
		return state.Receipt{}, 0, err
	}
	encoded, err := w.state.ReadArtifact(active.SubjectArtifact)
	if err != nil {
		return state.Receipt{}, 0, err
	}
	defer clear(encoded)
	signer, err := subject.Parse(encoded)
	if err != nil {
		return state.Receipt{}, 0, err
	}
	primary, certificateRetry, err := w.fetchStandaloneAfterWait(ctx,
		active.OrderURL, active.CertificateURL)
	if errors.Is(err, acmeflow.ErrCertificatePending) {
		return active, certificateRetry, nil
	}
	if err != nil {
		return state.Receipt{}, certificateRetry, err
	}
	storedPrimary, err := w.state.ReadArtifact(active.PrimaryArtifact)
	if err != nil || !bytes.Equal(primary.PEM, storedPrimary) ||
		!slices.Equal(usableAlternateURLs(primary), active.AlternateURLs) {
		return state.Receipt{}, 0, errWorkflow
	}
	prior, err := w.verify.Standalone(ctx, primary, signer)
	if err != nil || prior.Serial != active.Serial ||
		prior.TBSDigest != active.TBSDigest ||
		prior.PolicyDigest != active.PolicyDigest ||
		prior.LogNumber != active.LogNumber || prior.Index != active.Index {
		return state.Receipt{}, 0, errWorkflow
	}
	var verified mtcverify.Issuance
	var validCount int
	var hasPendingAlternative bool
	var pendingRetry time.Duration
	var unavailableCount int
	var invalidCount int
	var permanentRead bool
	var temporaryRead *acmeflow.ReadHTTPError
	for _, alternateURL := range active.AlternateURLs {
		if err := ctx.Err(); err != nil {
			return state.Receipt{}, 0, err
		}
		bundle, fetchErr := w.flow.FetchRelativeOnce(ctx, alternateURL,
			w.config.MaxBundleBytes)
		if fetchErr != nil {
			if errors.Is(fetchErr, context.Canceled) ||
				errors.Is(fetchErr, context.DeadlineExceeded) ||
				errors.Is(fetchErr, acmeflow.ErrReadUncertain) {
				return state.Receipt{}, 0, fetchErr
			}
			var read *acmeflow.ReadHTTPError
			if errors.As(fetchErr, &read) && read != nil {
				if !read.Temporary {
					permanentRead = true
					invalidCount++
					continue
				}
				hasPendingAlternative = true
				if read.RetryAfter > pendingRetry {
					pendingRetry = read.RetryAfter
				}
				if temporaryRead == nil {
					copy := *read
					temporaryRead = &copy
				}
				continue
			}
			if errors.Is(fetchErr, acmeflow.ErrOrder) {
				invalidCount++
				continue
			}
			unavailableCount++
			continue
		}
		if bundle.Pending {
			hasPendingAlternative = true
			if bundle.RetryAfter > pendingRetry {
				pendingRetry = bundle.RetryAfter
			}
			continue
		}
		candidate, verifyErr := w.verify.Relative(ctx, prior, bundle, signer)
		if errors.Is(verifyErr, context.Canceled) ||
			errors.Is(verifyErr, context.DeadlineExceeded) {
			return state.Receipt{}, 0, verifyErr
		}
		if verifyErr == nil {
			validCount++
			verified = candidate
		} else {
			invalidCount++
		}
	}
	if relativeReadRequiresOperator(validCount, permanentRead, hasPendingAlternative) {
		return state.Receipt{}, 0, errMTCReadPermanent
	}
	if decision := classifyRelativeCandidates(validCount, hasPendingAlternative,
		invalidCount, unavailableCount); decision != nil {
		return state.Receipt{}, 0, decision
	}
	if validCount == 0 {
		if hasPendingAlternative {
			if pendingRetry == 0 {
				pendingRetry = w.limits.retry
			}
			if pendingRetry <= 0 {
				return state.Receipt{}, 0, errRelativeWaitPersistence
			}
			notBefore := time.Now().UTC().Add(pendingRetry).
				Truncate(time.Second).Add(time.Second)
			if err := w.state.SaveRelativeWait(state.RelativeWait{
				FormatVersion:    state.FormatVersion,
				OrderURL:         active.OrderURL,
				ServerGeneration: active.ServerGeneration,
				NotBefore:        notBefore.Format(time.RFC3339),
				RequiresOperator: pendingRetry > w.limits.maxRetryAfter,
			}); err != nil {
				return state.Receipt{}, 0, errRelativeWaitPersistence
			}
			if pendingRetry > w.limits.maxRetryAfter {
				return state.Receipt{}, pendingRetry, errRetryAfterLimit
			}
			if temporaryRead != nil {
				temporaryRead.RetryAfter = pendingRetry
				return state.Receipt{}, pendingRetry, temporaryRead
			}
			return active, pendingRetry, nil
		}
		return state.Receipt{}, 0, errWorkflow
	}
	relativeArtifact, err := w.state.PutArtifact("relative",
		verified.RelativePEM)
	if err != nil {
		return state.Receipt{}, 0, err
	}
	intent, exists, err := w.state.LoadIntent()
	if err != nil {
		return state.Receipt{}, 0, err
	}
	landmarkID := base64.RawURLEncoding.EncodeToString(verified.LandmarkID)
	if !exists {
		id, err := operationID()
		if err != nil {
			return state.Receipt{}, 0, err
		}
		intent = state.InstallIntent{FormatVersion: state.FormatVersion,
			Relative: &state.RelativeIntent{
				OperationID: id, RelativeArtifact: relativeArtifact,
				ExpectedGeneration: active.ServerGeneration,
				Serial:             active.Serial, TBSDigest: active.TBSDigest,
				LandmarkID: landmarkID,
			},
		}
		if err := w.state.SaveIntent(intent); err != nil {
			return state.Receipt{}, 0, err
		}
	}
	relative := intent.Relative
	if relative == nil || relative.RelativeArtifact != relativeArtifact ||
		relative.ExpectedGeneration != active.ServerGeneration ||
		relative.Serial != active.Serial ||
		relative.TBSDigest != active.TBSDigest ||
		relative.LandmarkID != landmarkID {
		return state.Receipt{}, 0, errWorkflow
	}
	response, err := w.control.Do(ctx, control.Request{
		Version: control.Version, OperationID: relative.OperationID,
		Operation:          "attachRelative",
		Relative:           encodeControlBytes(verified.RelativePEM),
		ExpectedGeneration: active.ServerGeneration,
		ExpectedSerial:     active.Serial,
		ExpectedTBSDigest:  active.TBSDigest,
		ExpectedLandmarkID: landmarkID,
	})
	if err != nil || !acknowledged(response, state.Relative,
		active.Serial, active.TBSDigest, landmarkID) {
		return state.Receipt{}, 0, errWorkflow
	}
	next := active
	next.Stage = state.Relative
	next.RelativeArtifact = relativeArtifact
	next.LandmarkID = landmarkID
	next.ServerGeneration = response.Generation
	next.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := w.state.SaveActive(next); err != nil {
		return state.Receipt{}, 0, err
	}
	if err := w.state.ClearIntent(relative.OperationID); err != nil {
		return state.Receipt{}, 0, err
	}
	return next, 0, nil
}

func classifyRelativeCandidates(validCount int, hasPending bool,
	invalidCount, unavailableCount int,
) error {
	if validCount > 1 {
		return errRelativeAmbiguous
	}
	if validCount == 1 || hasPending {
		return nil
	}
	if invalidCount > 0 {
		return errRelativeInvalid
	}
	if unavailableCount > 0 {
		return errRelativeUnavailable
	}
	return errWorkflow
}

func relativeReadRequiresOperator(validCount int, permanentRead, hasPending bool) bool {
	return validCount == 0 && permanentRead && !hasPending
}
