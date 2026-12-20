// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/dnsidentity"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
)

var errGenericChallenge = errors.New("ACME challenge operation failed or requires inspection")
var errGenericChallengePending = errors.New("ACME challenge validation outcome remains uncertain")

type genericChallengeArgs struct {
	operation         string
	config            string
	id                string
	orderID           string
	authorizationURL  string
	challengeURL      string
	challengeType     string
	webroot           string
	confirmDNS        bool
	confirmDNSRemoved bool
	confirmRetry      bool
	adoptExisting     bool
}

type genericChallengeOutput struct {
	ID               string      `json:"challengeID"`
	LocalState       string      `json:"localState"`
	AuthorizationURL string      `json:"authorizationURL"`
	ChallengeURL     string      `json:"challengeURL"`
	Identifier       string      `json:"identifier"`
	Type             string      `json:"type"`
	HTTPPath         string      `json:"httpPath,omitempty"`
	HTTPContent      string      `json:"httpContent,omitempty"`
	DNSName          string      `json:"dnsName,omitempty"`
	DNSTXTValue      string      `json:"dnsTXTValue,omitempty"`
	RemoteStatus     acme.Status `json:"remoteAuthorizationStatus,omitempty"`
}

func parseGenericChallengeArgs(args []string) (genericChallengeArgs, error) {
	if len(args) < 2 || args[0] != "challenge" {
		return genericChallengeArgs{}, errGenericACMEConfig
	}
	parsed := genericChallengeArgs{operation: args[1]}
	switch parsed.operation {
	case "prepare", "publish", "activate", "show", "cleanup", "list":
	default:
		return genericChallengeArgs{}, errGenericACMEConfig
	}
	seen := make(map[string]bool)
	for index := 2; index < len(args); index++ {
		name, inlineValue, inline := strings.Cut(args[index], "=")
		if !strings.HasPrefix(name, "--") || seen[name] {
			return genericChallengeArgs{}, errGenericACMEConfig
		}
		seen[name] = true
		switch name {
		case "--confirm-dns-published", "--confirm-dns-removed", "--confirm-retry",
			"--adopt-existing":
			if inline {
				return genericChallengeArgs{}, errGenericACMEConfig
			}
		case "--config", "--challenge-id", "--operation-id", "--authorization-url",
			"--challenge-url", "--type", "--webroot":
			if inline {
				if inlineValue == "" {
					return genericChallengeArgs{}, errGenericACMEConfig
				}
				continue
			}
			index++
			if index >= len(args) || args[index] == "" {
				return genericChallengeArgs{}, errGenericACMEConfig
			}
		default:
			return genericChallengeArgs{}, errGenericACMEConfig
		}
	}
	flags := flag.NewFlagSet("ACME challenge", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&parsed.config, "config", "", "owner-only ACME configuration")
	flags.StringVar(&parsed.id, "challenge-id", "", "durable local challenge ID")
	flags.StringVar(&parsed.orderID, "operation-id", "", "optional local order ID")
	flags.StringVar(&parsed.authorizationURL, "authorization-url", "", "authorization URL")
	flags.StringVar(&parsed.challengeURL, "challenge-url", "", "challenge URL")
	flags.StringVar(&parsed.challengeType, "type", "", "http-01 or dns-01")
	flags.StringVar(&parsed.webroot, "webroot", "", "existing HTTP-01 document root")
	flags.BoolVar(&parsed.confirmDNS, "confirm-dns-published", false,
		"confirm that the exact DNS TXT is publicly available")
	flags.BoolVar(&parsed.confirmDNSRemoved, "confirm-dns-removed", false,
		"confirm that only this DNS TXT was removed")
	flags.BoolVar(&parsed.confirmRetry, "confirm-retry", false,
		"explicitly repeat an uncertain challenge activation")
	flags.BoolVar(&parsed.adoptExisting, "adopt-existing", false,
		"explicitly adopt an exact owner-controlled HTTP proof after interruption")
	if flags.Parse(args[2:]) != nil || flags.NArg() != 0 || parsed.config == "" {
		return genericChallengeArgs{}, errGenericACMEConfig
	}
	if parsed.operation == "prepare" {
		if parsed.id != "" || parsed.authorizationURL == "" ||
			parsed.challengeURL == "" ||
			(parsed.challengeType != "http-01" && parsed.challengeType != "dns-01") ||
			(parsed.challengeType == "http-01" && parsed.webroot == "") ||
			(parsed.challengeType == "dns-01" && parsed.webroot != "") ||
			parsed.confirmDNS || parsed.confirmDNSRemoved || parsed.confirmRetry ||
			parsed.adoptExisting {
			return genericChallengeArgs{}, errGenericACMEConfig
		}
	} else if parsed.operation == "list" {
		if parsed.id != "" || parsed.orderID != "" || parsed.authorizationURL != "" ||
			parsed.challengeURL != "" || parsed.challengeType != "" ||
			parsed.webroot != "" || parsed.confirmDNS || parsed.confirmDNSRemoved ||
			parsed.confirmRetry || parsed.adoptExisting {
			return genericChallengeArgs{}, errGenericACMEConfig
		}
	} else if parsed.id == "" || parsed.orderID != "" || parsed.authorizationURL != "" ||
		parsed.challengeURL != "" || parsed.challengeType != "" || parsed.webroot != "" ||
		(parsed.confirmDNS && parsed.operation != "activate") ||
		(parsed.confirmDNSRemoved && parsed.operation != "cleanup") ||
		(parsed.confirmRetry && parsed.operation != "activate") ||
		(parsed.adoptExisting && parsed.operation != "publish") {
		return genericChallengeArgs{}, errGenericACMEConfig
	}
	return parsed, nil
}

func runGenericACMEChallenge(ctx context.Context, args []string, output io.Writer) error {
	return runProfileACMEChallenge(ctx, args, output, false)
}

func runProfileACMEChallenge(ctx context.Context, args []string,
	output io.Writer, mtc bool,
) (result error) {
	if ctx == nil || output == nil {
		return errGenericACMEConfig
	}
	parsed, err := parseGenericChallengeArgs(args)
	if err != nil {
		return err
	}
	config, timeout, err := loadACMEProfileConfig(parsed.config, mtc)
	if err != nil {
		return err
	}
	requestContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if parsed.operation == "list" {
		return listGenericChallenges(config, output)
	}
	if parsed.operation == "cleanup" {
		handled, cleanupErr := cleanupGenericChallengeLocally(config,
			parsed, output)
		if handled {
			return cleanupErr
		}
		if cleanupErr != nil {
			return cleanupErr
		}
	}
	session, err := openGenericACMESession(requestContext, config, timeout)
	if err != nil {
		return errGenericChallenge
	}
	defer func() {
		result = errors.Join(result, session.Close())
	}()
	if parsed.operation == "prepare" {
		return prepareGenericChallenge(requestContext, session, parsed, output)
	}
	state, err := session.store.ReadChallengeState(parsed.id)
	if err != nil || state.Identity.AccountURL != session.record.AccountURL {
		return errGenericChallenge
	}
	switch parsed.operation {
	case "publish":
		return publishGenericChallenge(requestContext, session, state,
			parsed.adoptExisting, output)
	case "show":
		_, err := showGenericChallenge(requestContext, session, state, output)
		return err
	case "activate":
		return activateGenericChallenge(requestContext, session, state, parsed, output)
	case "cleanup":
		return cleanupGenericChallenge(requestContext, session, state, parsed, output)
	default:
		return errGenericACMEConfig
	}
}

func listGenericChallenges(config genericACMEConfig, output io.Writer) (result error) {
	store, err := config.openStore()
	if err != nil {
		return errGenericChallenge
	}
	defer func() { result = errors.Join(result, store.Close()) }()
	_, record, err := loadGenericAccount(store, config, false)
	if err != nil || record.AccountURL == "" {
		return errGenericChallenge
	}
	ids, err := store.ListChallengeIDs()
	if err != nil {
		return errGenericChallenge
	}
	for _, id := range ids {
		state, readErr := store.ReadChallengeState(id)
		if readErr != nil || state.Identity.AccountURL != record.AccountURL {
			return errGenericChallenge
		}
	}
	return json.NewEncoder(output).Encode(struct {
		ChallengeIDs []string `json:"challengeIDs"`
	}{ChallengeIDs: ids})
}

// A published proof that was never activated, or one whose terminal outcome
// was already observed, can be removed even while the CA is unavailable or
// the account is deactivated. An uncertain activation still needs a fresh
// authenticated authorization read before its lifecycle is closed.
func cleanupGenericChallengeLocally(config genericACMEConfig,
	args genericChallengeArgs, output io.Writer,
) (handled bool, result error) {
	store, err := config.openStore()
	if err != nil {
		return true, errGenericChallenge
	}
	defer func() { result = errors.Join(result, store.Close()) }()
	_, record, err := loadGenericAccount(store, config, false)
	if err != nil || record.AccountURL == "" {
		return true, errGenericChallenge
	}
	state, err := store.ReadChallengeState(args.id)
	if err != nil || state.Identity.AccountURL != record.AccountURL {
		return true, errGenericChallenge
	}
	if state.ActivationUncertain != nil || state.Published != nil {
		return false, nil
	}
	if state.Prepared != nil {
		return true, errGenericChallenge
	}
	if state.Cleaned != nil {
		return true, json.NewEncoder(output).Encode(
			genericChallengeOutputFromState(state, ""))
	}
	publication := state.CleanupNeeded
	if publication == nil || state.Identity.Type == "dns-01" &&
		!args.confirmDNSRemoved || state.Identity.Type == "http-01" &&
		args.confirmDNSRemoved {
		return true, errGenericChallenge
	}
	if state.Identity.Type == "http-01" &&
		removeGenericHTTPChallenge(state.Identity, *publication) != nil {
		return true, errGenericChallenge
	}
	next := state
	next.CleanupNeeded = nil
	next.Cleaned = &struct{}{}
	if err := store.ReplaceChallengeState(state, next); err != nil {
		return true, errGenericChallenge
	}
	return true, json.NewEncoder(output).Encode(
		genericChallengeOutputFromState(next, ""))
}

func prepareGenericChallenge(ctx context.Context, session *genericACMESession,
	args genericChallengeArgs, output io.Writer,
) error {
	if !acmeflow.ValidApprovedResourceURL(session.config.DirectoryURL,
		session.config.AllowedOrigins, args.authorizationURL) ||
		!acmeflow.ValidApprovedResourceURL(session.config.DirectoryURL,
			session.config.AllowedOrigins, args.challengeURL) {
		return errGenericChallenge
	}
	if _, err := session.store.ReadAuthorizationIntent(); err == nil ||
		!errors.Is(err, os.ErrNotExist) {
		return errGenericChallenge
	}
	ids, err := session.store.ListChallengeIDs()
	if err != nil {
		return errGenericChallenge
	}
	for _, existingID := range ids {
		existing, readErr := session.store.ReadChallengeState(existingID)
		if readErr != nil || existing.Identity.AccountURL != session.record.AccountURL {
			return errGenericChallenge
		}
		if existing.Cleaned == nil && existing.Identity.ChallengeURL == args.challengeURL {
			return errGenericChallenge
		}
	}
	authorization, err := session.client.GetGenericAuthorizationContext(ctx,
		args.authorizationURL)
	if err != nil || authorization == nil || authorization.ID != args.authorizationURL ||
		authorization.Status != acme.StatusPending ||
		!genericAuthorizationUnexpired(authorization) ||
		authorization.Identifier.Type != acme.DNS {
		return errGenericChallenge
	}
	canonicalName, valid := dnsidentity.CanonicalResponseName(
		authorization.Identifier.Value)
	if !valid || strings.HasPrefix(canonicalName, "*.") {
		return errGenericChallenge
	}
	if args.orderID != "" && !genericChallengeBelongsToOrder(ctx, session,
		args.orderID, authorization) {
		return errGenericChallenge
	}
	var selected *acme.Challenge
	for _, candidate := range authorization.Challenges {
		if candidate == nil || candidate.URL != args.challengeURL ||
			string(candidate.Type) != args.challengeType {
			continue
		}
		if selected != nil {
			return errGenericChallenge
		}
		selected = candidate
	}
	if selected == nil || selected.Status != acme.StatusPending ||
		(authorization.Wildcard && selected.Type == acme.HTTP01) {
		return errGenericChallenge
	}
	_, proof, err := acmeflow.GenericChallengeProof(selected, session.key)
	if err != nil {
		return errGenericChallenge
	}
	id, err := genericstate.NewChallengeID()
	if err != nil {
		return errGenericChallenge
	}
	identity := genericstate.ChallengeIdentity{
		AccountURL:       session.record.AccountURL,
		AccountKeyDigest: session.record.KeyDigest,
		OrderID:          args.orderID,
		AuthorizationURL: args.authorizationURL,
		ChallengeURL:     args.challengeURL,
		DNSName:          canonicalName,
		Wildcard:         authorization.Wildcard,
		Type:             args.challengeType,
		Token:            selected.Token,
		Proof:            proof,
		Webroot:          args.webroot,
	}
	state := genericstate.ChallengeState{
		FormatVersion: 1, ID: id, Identity: identity,
		Prepared: &struct{}{},
	}
	if err := session.store.CreateChallengeState(state); err != nil {
		return errGenericChallenge
	}
	return publishGenericChallenge(ctx, session, state, false, output)
}

func genericChallengeBelongsToOrder(ctx context.Context,
	session *genericACMESession, orderID string,
	authorization *acme.Authorization,
) bool {
	state, err := session.store.ReadOrderState(orderID)
	if err != nil || state.Identity.AccountURL != session.record.AccountURL ||
		state.Invalid != nil || state.CreationRejected != nil {
		return false
	}
	endpoint := orderStateURL(state)
	if endpoint == "" {
		return false
	}
	order, err := session.client.GetGenericOrderContext(ctx, endpoint)
	if err != nil || order == nil || order.Status != acme.StatusPending ||
		(!order.ExpiresAt.IsZero() && !time.Now().Before(order.ExpiresAt)) ||
		validateGenericOrderSnapshot(state, order) != nil ||
		!slices.Contains(order.AuthorizationURLs, authorization.ID) {
		return false
	}
	name, valid := dnsidentity.CanonicalResponseName(
		authorization.Identifier.Value)
	if !valid {
		return false
	}
	if authorization.Wildcard {
		name = "*." + name
	}
	return slices.Contains(state.Identity.Identifiers, name)
}

func publishGenericChallenge(ctx context.Context, session *genericACMESession,
	state genericstate.ChallengeState, adoptExisting bool, output io.Writer,
) error {
	if state.Prepared == nil ||
		session.record.KeyDigest != state.Identity.AccountKeyDigest {
		return errGenericChallenge
	}
	authorization, challenge, err := readBoundGenericChallenge(ctx, session, state)
	if err != nil || authorization.Status != acme.StatusPending ||
		!genericAuthorizationUnexpired(authorization) ||
		challenge == nil || challenge.Status != acme.StatusPending ||
		!genericChallengeOrderAllowsMutation(ctx, session, state, authorization) {
		return errGenericChallenge
	}
	publication := genericstate.ChallengePublication{}
	if state.Identity.Type == "http-01" {
		var err error
		publication, err = publishGenericHTTPChallenge(state.Identity,
			adoptExisting)
		if err != nil {
			return errGenericChallenge
		}
	} else if adoptExisting {
		return errGenericChallenge
	}
	next := state
	next.Prepared = nil
	next.Published = &publication
	if err := session.store.ReplaceChallengeState(state, next); err != nil {
		return errGenericChallenge
	}
	return json.NewEncoder(output).Encode(genericChallengeOutputFromState(next, ""))
}

func genericChallengeOutputFromState(state genericstate.ChallengeState,
	remote acme.Status,
) genericChallengeOutput {
	identity := state.Identity
	result := genericChallengeOutput{
		ID: state.ID, LocalState: genericChallengeStateName(state),
		AuthorizationURL: identity.AuthorizationURL,
		ChallengeURL:     identity.ChallengeURL,
		Identifier:       identity.DNSName, Type: identity.Type,
		RemoteStatus: remote,
	}
	if identity.Type == "http-01" {
		result.HTTPPath = "/.well-known/acme-challenge/" + identity.Token
		result.HTTPContent = identity.Proof
	} else {
		result.DNSName = "_acme-challenge." + identity.DNSName + "."
		result.DNSTXTValue = identity.Proof
	}
	return result
}

func genericChallengeStateName(state genericstate.ChallengeState) string {
	switch {
	case state.Prepared != nil:
		return "prepared"
	case state.Published != nil:
		return "published"
	case state.ActivationUncertain != nil:
		return "validation-uncertain"
	case state.CleanupNeeded != nil:
		return "cleanup-needed"
	case state.Cleaned != nil:
		return "cleaned"
	default:
		return "invalid-local-state"
	}
}

func readBoundGenericChallenge(ctx context.Context,
	session *genericACMESession, state genericstate.ChallengeState,
) (*acme.Authorization, *acme.Challenge, error) {
	identity := state.Identity
	if !acmeflow.ValidApprovedResourceURL(session.config.DirectoryURL,
		session.config.AllowedOrigins, identity.AuthorizationURL) ||
		!acmeflow.ValidApprovedResourceURL(session.config.DirectoryURL,
			session.config.AllowedOrigins, identity.ChallengeURL) {
		return nil, nil, errGenericChallenge
	}
	authorization, err := session.client.GetGenericAuthorizationContext(ctx,
		identity.AuthorizationURL)
	if err != nil || authorization == nil ||
		authorization.ID != identity.AuthorizationURL ||
		authorization.Identifier.Type != acme.DNS ||
		!dnsidentity.EqualResponseName(authorization.Identifier.Value,
			identity.DNSName) ||
		authorization.Wildcard != identity.Wildcard {
		return nil, nil, errGenericChallenge
	}
	var selected *acme.Challenge
	for _, candidate := range authorization.Challenges {
		if candidate == nil || candidate.URL != identity.ChallengeURL {
			continue
		}
		if string(candidate.Type) != identity.Type ||
			candidate.Token != identity.Token {
			return nil, nil, errGenericChallenge
		}
		if selected != nil {
			return nil, nil, errGenericChallenge
		}
		selected = candidate
	}
	if selected == nil && !genericAuthorizationTerminal(authorization.Status) {
		return nil, nil, errGenericChallenge
	}
	if selected != nil {
		if session.record.KeyDigest == identity.AccountKeyDigest {
			_, proof, err := acmeflow.GenericChallengeProof(selected, session.key)
			if err != nil || proof != identity.Proof {
				return nil, nil, errGenericChallenge
			}
		}
	}
	return authorization, selected, nil
}

func showGenericChallenge(ctx context.Context, session *genericACMESession,
	state genericstate.ChallengeState, output io.Writer,
) (acme.Status, error) {
	authorization, _, err := readBoundGenericChallenge(ctx, session, state)
	if err != nil {
		return "", err
	}
	state, err = recordGenericChallengeTerminal(session.store, state, authorization.Status)
	if err != nil {
		return "", err
	}
	return authorization.Status, json.NewEncoder(output).Encode(
		genericChallengeOutputFromState(state, authorization.Status))
}

func recordGenericChallengeTerminal(store *genericstate.Store,
	state genericstate.ChallengeState, status acme.Status,
) (genericstate.ChallengeState, error) {
	if (state.ActivationUncertain != nil || state.Published != nil) &&
		genericAuthorizationTerminal(status) {
		next := state
		publication := state.ActivationUncertain
		if publication == nil {
			publication = state.Published
		}
		next.ActivationUncertain = nil
		next.Published = nil
		next.CleanupNeeded = publication
		if err := store.ReplaceChallengeState(state, next); err != nil {
			return state, errGenericChallenge
		}
		state = next
	}
	return state, nil
}

func genericAuthorizationTerminal(status acme.Status) bool {
	switch status {
	case acme.StatusValid, acme.StatusInvalid, acme.StatusDeactivated,
		acme.StatusRevoked, acme.Status("expired"):
		return true
	default:
		return false
	}
}

func genericAuthorizationUnexpired(authorization *acme.Authorization) bool {
	return authorization != nil && (authorization.ExpiresAt.IsZero() ||
		time.Now().Before(authorization.ExpiresAt))
}

// Recheck an order-bound authorization immediately before local publication
// or a signed validation request. Reading an uncertain remote outcome and
// cleaning an owned proof remain possible after the order stops being pending.
func genericChallengeOrderAllowsMutation(ctx context.Context,
	session *genericACMESession, state genericstate.ChallengeState,
	authorization *acme.Authorization,
) bool {
	return state.Identity.OrderID == "" || genericChallengeBelongsToOrder(ctx,
		session, state.Identity.OrderID, authorization)
}

func activateGenericChallenge(ctx context.Context, session *genericACMESession,
	state genericstate.ChallengeState, args genericChallengeArgs, output io.Writer,
) error {
	if state.Published == nil && state.ActivationUncertain == nil {
		return errGenericChallenge
	}
	if session.record.KeyDigest != state.Identity.AccountKeyDigest {
		return errGenericChallengePending
	}
	authorization, challenge, err := readBoundGenericChallenge(ctx, session, state)
	if err != nil {
		return err
	}
	if genericAuthorizationTerminal(authorization.Status) {
		if state.ActivationUncertain == nil {
			return errGenericChallenge
		}
		status, err := showGenericChallenge(ctx, session, state, output)
		if err != nil {
			return err
		}
		if status != acme.StatusValid {
			return errGenericChallenge
		}
		return nil
	}
	if authorization.Status != acme.StatusPending ||
		!genericAuthorizationUnexpired(authorization) || challenge == nil ||
		challenge.Status != acme.StatusPending ||
		!genericChallengeOrderAllowsMutation(ctx, session, state, authorization) ||
		state.ActivationUncertain != nil && !args.confirmRetry ||
		state.Identity.Type == "dns-01" && !args.confirmDNS ||
		state.Identity.Type == "http-01" && args.confirmDNS ||
		state.Identity.Type == "dns-01" && args.confirmRetry && !args.confirmDNS {
		return errGenericChallengePending
	}
	publication := state.Published
	if publication == nil {
		publication = state.ActivationUncertain
	}
	if publication.Attempts >= genericstate.MaxChallengeActivationAttempts {
		return errGenericChallengePending
	}
	if state.Identity.Type == "http-01" &&
		ensureGenericHTTPChallenge(state.Identity, *publication) != nil {
		return errGenericChallenge
	}
	next := state
	updatedPublication := *publication
	updatedPublication.Attempts++
	next.Published = nil
	next.ActivationUncertain = &updatedPublication
	if err := session.store.ReplaceChallengeState(state, next); err != nil {
		return errGenericChallenge
	}
	state = next
	activated, err := session.client.ActivateGenericChallengeContext(ctx,
		state.Identity.ChallengeURL)
	if err != nil {
		return errGenericChallengePending
	}
	if activated == nil || activated.URL != state.Identity.ChallengeURL ||
		activated.Token != state.Identity.Token ||
		string(activated.Type) != state.Identity.Type {
		return errGenericChallengePending
	}
	status, err := showGenericChallenge(ctx, session, state, output)
	if err != nil {
		return err
	}
	if genericAuthorizationTerminal(status) && status != acme.StatusValid {
		return errGenericChallenge
	}
	current, err := session.store.ReadChallengeState(state.ID)
	if err != nil {
		return errGenericChallengePending
	}
	if current.CleanupNeeded == nil || status != acme.StatusValid {
		return errGenericChallengePending
	}
	return nil
}

func cleanupGenericChallenge(ctx context.Context, session *genericACMESession,
	state genericstate.ChallengeState, args genericChallengeArgs, output io.Writer,
) error {
	if state.Cleaned != nil {
		return json.NewEncoder(output).Encode(genericChallengeOutputFromState(state, ""))
	}
	if state.Prepared != nil {
		return errGenericChallenge
	}
	if state.Published != nil || state.ActivationUncertain != nil {
		authorization, _, err := readBoundGenericChallenge(ctx, session, state)
		if err != nil || !genericAuthorizationTerminal(authorization.Status) {
			return errGenericChallengePending
		}
		state, err = recordGenericChallengeTerminal(session.store, state,
			authorization.Status)
		if err != nil {
			return errGenericChallengePending
		}
	}
	publication := state.CleanupNeeded
	if publication == nil || state.Identity.Type == "dns-01" && !args.confirmDNSRemoved ||
		state.Identity.Type == "http-01" && args.confirmDNSRemoved {
		return errGenericChallenge
	}
	if state.Identity.Type == "http-01" {
		if err := removeGenericHTTPChallenge(state.Identity, *publication); err != nil {
			return errGenericChallenge
		}
	}
	next := state
	next.CleanupNeeded = nil
	next.Cleaned = &struct{}{}
	if err := session.store.ReplaceChallengeState(state, next); err != nil {
		return errGenericChallenge
	}
	return json.NewEncoder(output).Encode(genericChallengeOutputFromState(next, ""))
}
