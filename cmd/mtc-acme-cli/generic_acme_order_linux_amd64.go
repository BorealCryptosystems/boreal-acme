// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strings"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/acme"
	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
	"github.com/BorealCryptosystems/boreal-acme/internal/jose"
)

var errGenericOrder = errors.New("ACME order operation failed or remains uncertain")
var errGenericOrderPending = errors.New("ACME order requires inspection or authorization before continuation")

type genericOrderArgs struct {
	command              string
	operation            string
	config               string
	certProfile          string
	operationID          string
	previousOperationID  string
	orderURL             string
	csrPath              string
	subjectKeyPath       string
	generateP256         bool
	domains              []string
	adopt                bool
	confirmFinalizeRetry bool
}

type genericACMESession struct {
	store            *genericstate.Store
	client           *ca.ACMEClient
	key              *jose.JSONWebKey
	record           genericstate.Record
	certificateRoots *x509.CertPool
	config           genericACMEConfig
}

func (session *genericACMESession) Close() error {
	if session == nil || session.store == nil {
		return nil
	}
	err := session.store.Close()
	session.store = nil
	return err
}

func openGenericACMESession(ctx context.Context, config genericACMEConfig,
	timeout time.Duration,
) (opened *genericACMESession, result error) {
	if err := validateMTCTrustReady(config, nil); err != nil {
		return nil, err
	}
	store, err := config.openStore()
	if err != nil {
		return nil, errGenericOrder
	}
	closeOnFailure := true
	defer func() {
		if closeOnFailure {
			if closeErr := store.Close(); closeErr != nil {
				result = errors.Join(result, errGenericOrder)
			}
		}
	}()
	key, record, err := loadGenericAccount(store, config, false)
	if err != nil || record.Phase != genericstate.Active ||
		record.AccountURL == "" || !acmeflow.ValidApprovedResourceURL(
		config.DirectoryURL, config.AllowedOrigins, record.AccountURL) {
		return nil, errGenericOrder
	}
	roots, err := genericACMERoots(config.RootCAFile)
	if err != nil {
		return nil, errGenericOrder
	}
	certificateRoots, err := genericACMERoots(config.CertRootCAFile)
	if err != nil {
		return nil, errGenericOrder
	}
	identity, err := genericACMEClientIdentity(config)
	if err != nil {
		return nil, errGenericOrder
	}
	client, err := ca.NewGenericACMEClientWithContext(ctx,
		ca.GenericACMEClientConfig{
			DirectoryURL:              config.DirectoryURL,
			AccountKey:                key,
			AllowedOrigins:            config.AllowedOrigins,
			RootCAs:                   roots,
			ClientCertificate:         identity,
			Timeout:                   timeout,
			AllowMissingAccountOrders: config.MTCIssuanceOnly,
		})
	if err != nil {
		return nil, errGenericOrder
	}
	account, err := client.RecoverExistingACMEAccountContext(ctx)
	if err != nil || account == nil || account.Status != acme.StatusValid ||
		client.AccountURL() != record.AccountURL {
		return nil, errGenericOrder
	}
	closeOnFailure = false
	return &genericACMESession{
		store: store, client: client, key: key, record: record,
		certificateRoots: certificateRoots, config: config,
	}, nil
}

func parseGenericOrderArgs(args []string) (genericOrderArgs, error) {
	if len(args) == 0 {
		return genericOrderArgs{}, errGenericACMEConfig
	}
	result := genericOrderArgs{command: args[0]}
	start := 1
	switch result.command {
	case "issue", "renew", "rekey", "renewal-info", "resume":
	case "order":
		if len(args) < 2 {
			return genericOrderArgs{}, errGenericACMEConfig
		}
		result.operation = args[1]
		if result.operation != "list" && result.operation != "remote-list" &&
			result.operation != "show" &&
			result.operation != "relative" {
			return genericOrderArgs{}, errGenericACMEConfig
		}
		start = 2
	default:
		return genericOrderArgs{}, errGenericACMEConfig
	}
	seenFlags := make(map[string]bool)
	for index := start; index < len(args); index++ {
		name, inlineValue, inline := strings.Cut(args[index], "=")
		if !strings.HasPrefix(name, "--") ||
			(seenFlags[name] && name != "--domain") {
			return genericOrderArgs{}, errGenericACMEConfig
		}
		seenFlags[name] = true
		switch name {
		case "--adopt", "--confirm-finalize-retry", "--generate-p256":
			if inline {
				return genericOrderArgs{}, errGenericACMEConfig
			}
		case "--config", "--operation-id", "--previous-operation-id",
			"--order-url", "--csr", "--subject-key", "--domain",
			"--cert-profile":
			if inline {
				if inlineValue == "" {
					return genericOrderArgs{}, errGenericACMEConfig
				}
				continue
			}
			index++
			if index >= len(args) || args[index] == "" {
				return genericOrderArgs{}, errGenericACMEConfig
			}
		default:
			return genericOrderArgs{}, errGenericACMEConfig
		}
	}
	flags := flag.NewFlagSet("ACME order", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&result.config, "config", "", "owner-only ACME configuration")
	flags.StringVar(&result.certProfile, "cert-profile", "", "advertised ACME certificate profile")
	flags.StringVar(&result.operationID, "operation-id", "", "durable local order ID")
	flags.StringVar(&result.previousOperationID, "previous-operation-id", "",
		"verified predecessor operation ID")
	flags.StringVar(&result.orderURL, "order-url", "", "selected order URL")
	flags.StringVar(&result.csrPath, "csr", "", "owner-only signed CSR")
	flags.StringVar(&result.subjectKeyPath, "subject-key", "",
		"owner-only PKCS#8 key matching the CSR")
	flags.BoolVar(&result.generateP256, "generate-p256", false,
		"generate a local P-256 key and signed CSR")
	flags.Func("domain", "DNS name for a generated CSR", func(value string) error {
		if value == "" || len(result.domains) >= 100 {
			return errGenericACMEConfig
		}
		result.domains = append(result.domains, value)
		return nil
	})
	flags.BoolVar(&result.adopt, "adopt", false, "explicitly select an existing order")
	flags.BoolVar(&result.confirmFinalizeRetry, "confirm-finalize-retry", false,
		"explicitly repeat a finalize request after an uncertain outcome")
	if flags.Parse(args[start:]) != nil || flags.NArg() != 0 || result.config == "" {
		return genericOrderArgs{}, errGenericACMEConfig
	}
	switch result.command {
	case "issue":
		if !validClassicSubjectOptions(result) || result.operationID != "" ||
			result.previousOperationID != "" ||
			result.orderURL != "" || result.adopt || result.confirmFinalizeRetry {
			return genericOrderArgs{}, errGenericACMEConfig
		}
	case "renew", "rekey":
		if result.certProfile != "" || !validClassicSubjectOptions(result) || result.previousOperationID == "" ||
			(result.command == "renew" && result.generateP256) ||
			result.operationID != "" || result.orderURL != "" ||
			result.adopt || result.confirmFinalizeRetry {
			return genericOrderArgs{}, errGenericACMEConfig
		}
	case "renewal-info":
		if result.certProfile != "" || result.csrPath != "" || result.subjectKeyPath != "" ||
			result.generateP256 || len(result.domains) != 0 ||
			result.previousOperationID == "" ||
			result.operationID != "" || result.orderURL != "" ||
			result.adopt || result.confirmFinalizeRetry {
			return genericOrderArgs{}, errGenericACMEConfig
		}
	case "resume":
		if result.certProfile != "" || result.operationID == "" || result.csrPath != "" ||
			result.subjectKeyPath != "" || result.generateP256 ||
			len(result.domains) != 0 ||
			result.previousOperationID != "" ||
			(result.orderURL != "" && !result.adopt) ||
			(result.adopt && result.orderURL == "") {
			return genericOrderArgs{}, errGenericACMEConfig
		}
	case "order":
		if result.certProfile != "" || result.csrPath != "" || result.subjectKeyPath != "" ||
			result.generateP256 || len(result.domains) != 0 ||
			result.orderURL != "" ||
			result.previousOperationID != "" ||
			result.adopt || result.confirmFinalizeRetry ||
			((result.operation == "list" || result.operation == "remote-list") &&
				result.operationID != "") ||
			(result.operation != "list" && result.operation != "remote-list" &&
				result.operationID == "") {
			return genericOrderArgs{}, errGenericACMEConfig
		}
	}
	return result, nil
}

func validClassicSubjectOptions(args genericOrderArgs) bool {
	if args.generateP256 {
		return args.csrPath == "" && args.subjectKeyPath == "" &&
			len(args.domains) > 0
	}
	return args.csrPath != "" && len(args.domains) == 0
}

type genericOrderOutput struct {
	OperationID         string                    `json:"operationID"`
	Operation           string                    `json:"operation,omitempty"`
	PreviousOperationID string                    `json:"previousOperationID,omitempty"`
	LocalState          string                    `json:"localState"`
	OrderURL            string                    `json:"orderURL,omitempty"`
	RemoteStatus        acme.Status               `json:"remoteStatus,omitempty"`
	Identifiers         []acme.Identifier         `json:"identifiers,omitempty"`
	Authorizations      []genericAuthzInstruction `json:"authorizations,omitempty"`
	CertificateURL      string                    `json:"certificateURL,omitempty"`
	CertificateChain    string                    `json:"certificateChainPEM,omitempty"`
	CurrentPointer      string                    `json:"currentPointer,omitempty"`
	MTCStandalonePEM    string                    `json:"mtcStandalonePEM,omitempty"`
	MTCUnverifiedPEM    string                    `json:"mtcUnverifiedPEM,omitempty"`
	VerificationStatus  string                    `json:"verificationStatus,omitempty"`
}

func runGenericACMEOrder(ctx context.Context, args []string, output io.Writer) error {
	return runProfileACMEOrder(ctx, args, output, false)
}

func runProfileACMEOrder(ctx context.Context, args []string, output io.Writer,
	mtc bool,
) (result error) {
	if ctx == nil || output == nil {
		return errGenericACMEConfig
	}
	parsed, err := parseGenericOrderArgs(args)
	if err != nil {
		return err
	}
	if parsed.certProfile != "" && (!mtc || !acme.ValidCertificateProfile(parsed.certProfile)) {
		return errGenericACMEConfig
	}
	config, timeout, err := loadACMEProfileConfig(parsed.config, mtc)
	if err != nil {
		return err
	}
	if config.MTCIssuanceOnly {
		switch parsed.command {
		case "issue":
			if parsed.certProfile == "" {
				return errGenericACMEConfig
			}
		case "resume":
		case "order":
			if parsed.operation == "relative" {
				return errGenericACMEConfig
			}
		default:
			return errGenericACMEConfig
		}
	}
	if parsed.command == "order" && parsed.operation == "relative" &&
		!config.mtcProfile {
		return errGenericACMEConfig
	}
	requestContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if parsed.command == "order" && parsed.operation == "list" {
		return listGenericOrders(config, output)
	}
	session, err := openGenericACMESession(requestContext, config, timeout)
	if err != nil {
		return err
	}
	defer func() {
		if err := session.Close(); err != nil {
			result = errors.Join(result, errGenericOrder)
		}
	}()
	switch parsed.command {
	case "issue", "renew", "rekey":
		return createGenericOrder(requestContext, session, parsed, output)
	case "renewal-info":
		return readGenericRenewalInfo(requestContext, session,
			parsed.previousOperationID, output)
	case "resume":
		return resumeGenericOrder(requestContext, session, parsed, output)
	case "order":
		if parsed.operation == "remote-list" {
			return listRemoteGenericOrders(requestContext, session, output)
		}
		if parsed.operation == "relative" {
			return readGenericMTCRelative(requestContext, session,
				parsed.operationID, output)
		}
		return showGenericOrder(requestContext, session, parsed.operationID, output)
	default:
		return errGenericACMEConfig
	}
}

func listGenericOrders(config genericACMEConfig, output io.Writer) (result error) {
	store, err := config.openStore()
	if err != nil {
		return errGenericOrder
	}
	defer func() {
		if err := store.Close(); err != nil {
			result = errors.Join(result, errGenericOrder)
		}
	}()
	ids, err := store.ListOrderOperationIDs()
	if err != nil {
		return errGenericOrder
	}
	return json.NewEncoder(output).Encode(struct {
		OperationIDs []string `json:"operationIDs"`
	}{OperationIDs: ids})
}

// The server may omit orders from this RFC 8555 list. In particular, an
// absent URL cannot resolve an uncertain newOrder request by itself.
func listRemoteGenericOrders(ctx context.Context, session *genericACMESession,
	output io.Writer,
) error {
	urls, err := session.client.GetAccountOrdersContext(ctx)
	if err != nil {
		return errGenericOrder
	}
	for _, resource := range urls {
		if !acmeflow.ValidApprovedResourceURL(session.config.DirectoryURL,
			session.config.AllowedOrigins, resource) {
			return errGenericOrder
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(struct {
		ReportedOrderURLs []string `json:"reportedOrderURLs"`
	}{ReportedOrderURLs: urls})
}

func showGenericOrder(ctx context.Context, session *genericACMESession,
	operationID string, output io.Writer,
) error {
	state, err := session.store.ReadOrderState(operationID)
	if err != nil || state.Identity.AccountURL != session.record.AccountURL {
		return errGenericOrder
	}
	local := genericOrderOutput{
		OperationID:         operationID,
		Operation:           state.Identity.Operation,
		PreviousOperationID: state.Identity.PreviousOperationID,
		LocalState:          orderStateName(state),
		OrderURL:            orderStateURL(state),
	}
	if local.OrderURL == "" {
		return json.NewEncoder(output).Encode(local)
	}
	if !acmeflow.ValidApprovedResourceURL(session.config.DirectoryURL,
		session.config.AllowedOrigins, local.OrderURL) {
		return errGenericOrder
	}
	order, err := session.client.GetGenericOrderContext(ctx, local.OrderURL)
	if err != nil || validateGenericOrderSnapshot(state, order) != nil {
		return errGenericOrder
	}
	local.RemoteStatus = order.Status
	local.Identifiers = order.Identifiers
	local.CertificateURL = order.CertificateURL
	if order.Status == acme.StatusPending {
		local.Authorizations, err = inspectGenericOrderAuthorizations(ctx,
			session, order)
		if err != nil {
			return errGenericOrder
		}
	}
	return json.NewEncoder(output).Encode(local)
}

func orderStateName(state genericstate.OrderState) string {
	switch {
	case state.CreationUncertain != nil:
		return "creation-uncertain"
	case state.CreationRejected != nil:
		return "creation-rejected"
	case state.KnownPending != nil:
		return "known-pending"
	case state.Ready != nil:
		return "ready"
	case state.FinalizeUncertain != nil:
		return "finalize-uncertain"
	case state.Processing != nil:
		return "processing"
	case state.Valid != nil:
		return "valid"
	case state.Invalid != nil:
		return "invalid"
	default:
		return "invalid-local-state"
	}
}

func orderStateURL(state genericstate.OrderState) string {
	if state.CreationUncertain != nil {
		return state.CreationUncertain.KnownURL
	}
	for _, resource := range []*genericstate.OrderResource{
		state.KnownPending, state.Ready,
		state.Processing, state.Valid, state.Invalid,
	} {
		if resource != nil {
			return resource.URL
		}
	}
	if state.FinalizeUncertain != nil {
		return state.FinalizeUncertain.URL
	}
	return ""
}

func validateGenericOrderSnapshot(state genericstate.OrderState,
	order *acme.Order,
) error {
	if order == nil || order.ID != orderStateURL(state) ||
		order.Replaces != state.Identity.Replaces ||
		state.Identity.CertProfile != "" && order.Profile != state.Identity.CertProfile {
		return errGenericOrder
	}
	if state.Ready != nil && order.Status == acme.StatusPending ||
		state.FinalizeUncertain != nil && order.Status == acme.StatusPending ||
		state.Processing != nil && (order.Status == acme.StatusPending ||
			order.Status == acme.StatusReady) ||
		state.Valid != nil && order.Status != acme.StatusValid {
		return errGenericOrder
	}
	identifiers := make([]acme.Identifier, 0, len(state.Identity.Identifiers))
	for _, name := range state.Identity.Identifiers {
		identifiers = append(identifiers, acme.Identifier{
			Type: acme.DNS, Value: name,
		})
	}
	csr, err := x509.ParseCertificateRequest(state.Identity.CSRDER)
	if err != nil {
		return errGenericOrder
	}
	csrIdentifiers, err := acmeflow.GenericCSRIdentifiers(csr)
	if err != nil || len(csrIdentifiers) != len(identifiers) {
		return errGenericOrder
	}
	for index := range identifiers {
		if identifiers[index] != csrIdentifiers[index] {
			return errGenericOrder
		}
	}
	if acmeflow.MatchGenericOrderIdentifiers(order, identifiers) != nil {
		return errGenericOrder
	}
	for _, resource := range []*genericstate.OrderResource{
		state.KnownPending, state.Ready,
		state.Processing, state.Valid, state.Invalid,
	} {
		if resource == nil {
			continue
		}
		if resource.FinalizeURL != order.FinalizeURL ||
			resource.CertificateURL != "" &&
				resource.CertificateURL != order.CertificateURL {
			return errGenericOrder
		}
	}
	if state.FinalizeUncertain != nil {
		resource := state.FinalizeUncertain
		if resource.FinalizeURL != order.FinalizeURL ||
			resource.CertificateURL != "" &&
				resource.CertificateURL != order.CertificateURL {
			return errGenericOrder
		}
	}
	return nil
}
