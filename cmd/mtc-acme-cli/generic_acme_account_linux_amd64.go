// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/account"
	"github.com/BorealCryptosystems/boreal-acme/internal/acme"
	acmeAPI "github.com/BorealCryptosystems/boreal-acme/internal/acme/api"
	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
	"github.com/BorealCryptosystems/boreal-acme/internal/jose"
)

var errGenericACMEAccount = errors.New("ACME account operation failed or remains uncertain")
var errGenericACMEInterrupted = errors.New("ACME request interrupted; inspect durable account state before retry")
var errGenericACMEDirectoryUnavailable = errors.New("ACME directory unavailable before account mutation")
var errGenericACMEKeyChangeNotSent = errors.New("ACME key-change was not sent; previous account key remains active")
var errGenericACMEKeyChangeRejected = errors.New("ACME key-change was rejected; previous account key remains active")
var errGenericACMEKeyChangeRetryable = errors.New("ACME key-change not confirmed; retry the same candidate explicitly")
var errGenericACMEKeyChangeAmbiguous = errors.New("ACME key-change remains uncertain; inspect both account keys")

type genericACMEUserActionError struct {
	TermsURL    string
	InstanceURL string
}

func (e *genericACMEUserActionError) Error() string {
	return fmt.Sprintf("ACME requires human action; terms: %s; instructions: %s",
		e.TermsURL, e.InstanceURL)
}

type genericAccountOutput struct {
	AccountURL string             `json:"accountURL,omitempty"`
	Status     string             `json:"status,omitempty"`
	Contacts   []string           `json:"contacts,omitempty"`
	OrdersURL  string             `json:"ordersURL,omitempty"`
	LocalPhase genericstate.Phase `json:"localPhase"`
	LocalOnly  bool               `json:"localOnly,omitempty"`
}

func parseAccountArgs(args []string) (string, string, error) {
	if len(args) < 2 || args[0] != "account" {
		return "", "", errGenericACMEConfig
	}
	operation := args[1]
	switch operation {
	case "register", "recover", "show", "update", "deactivate":
	default:
		return "", "", errGenericACMEConfig
	}
	path, err := parseAccountConfigPath(args[2:])
	return operation, path, err
}

func parseGenericAccountArgs(args []string) (string, string, error) {
	if len(args) > 1 && args[0] == "account" && args[1] == "key-change" {
		path, err := parseAccountConfigPath(args[2:])
		return "key-change", path, err
	}
	return parseAccountArgs(args)
}

func parseAccountConfigPath(args []string) (string, error) {
	flags := flag.NewFlagSet("account", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var path string
	flags.StringVar(&path, "config", "", "owner-only ACME configuration")
	if parseUniqueACMEFlags(flags, args) != nil || path == "" {
		return "", errGenericACMEConfig
	}
	return path, nil
}

// Reject ambiguous repeated options before FlagSet can apply its last-wins
// behavior. Values are skipped according to the registered flag type, so
// --name=value and --name value retain the same parsing contract.
func parseUniqueACMEFlags(flags *flag.FlagSet, args []string) error {
	seen := make(map[string]bool, len(args))
	for i := 0; i < len(args); i++ {
		token := args[i]
		var nameValue string
		switch {
		case strings.HasPrefix(token, "--"):
			nameValue = token[2:]
		case strings.HasPrefix(token, "-"):
			nameValue = token[1:]
		default:
			return errGenericACMEConfig
		}
		name, _, assigned := strings.Cut(nameValue, "=")
		option := flags.Lookup(name)
		if option == nil || seen[name] {
			return errGenericACMEConfig
		}
		seen[name] = true
		boolean, ok := option.Value.(interface{ IsBoolFlag() bool })
		if !assigned && !(ok && boolean.IsBoolFlag()) {
			i++
			if i >= len(args) {
				return errGenericACMEConfig
			}
		}
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return errGenericACMEConfig
	}
	return nil
}

func runGenericACME(ctx context.Context, args []string, output io.Writer) error {
	return runProfileACMEAccount(ctx, args, output, false)
}

func runProfileACMEAccount(ctx context.Context, args []string, output io.Writer,
	mtc bool,
) error {
	if ctx == nil || output == nil || len(args) < 2 || args[0] != "account" {
		return errGenericACMEConfig
	}
	operation, path, err := parseGenericAccountArgs(args)
	if err != nil {
		return err
	}
	config, timeout, err := loadACMEProfileConfig(path, mtc)
	if err != nil {
		return err
	}
	openStore := genericstate.Open
	if mtc {
		openStore = genericstate.OpenMTCClient
	}
	return runACMEAccountOperation(ctx, operation, output, config, timeout, openStore)
}

func runACMEAccountOperation(ctx context.Context, operation string,
	output io.Writer, config genericACMEConfig, timeout time.Duration,
	openStore func(string) (*genericstate.Store, error),
) (result error) {
	if ctx == nil || output == nil || openStore == nil ||
		timeout <= 0 || timeout > 10*time.Minute {
		return errGenericACMEConfig
	}
	operationContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if operationContext.Err() != nil {
		return operationContext.Err()
	}
	store, err := openStore(config.StateDirectory)
	if err != nil {
		return errGenericACMEAccount
	}
	defer func() {
		if store != nil {
			if closeErr := store.Close(); closeErr != nil {
				result = errors.Join(result, errGenericACMEAccount)
			}
		}
	}()
	key, record, err := loadGenericAccount(store, config, operation == "register")
	if err != nil {
		return errGenericACMEAccount
	}
	if record.AccountURL != "" && !acmeflow.ValidApprovedResourceURL(
		config.DirectoryURL, config.AllowedOrigins, record.AccountURL) {
		return errGenericACMEAccount
	}
	if operation == "recover" && record.Phase == genericstate.RotationCleanup {
		if err := finishGenericKeyCleanup(store, &record); err != nil {
			return errGenericACMEAccount
		}
	}
	if operation == "show" &&
		(record.Phase == genericstate.Deactivated || record.Phase == genericstate.Revoked) {
		status := acme.StatusDeactivated
		if record.Phase == genericstate.Revoked {
			status = acme.StatusRevoked
		}
		local := genericAccountOutput{
			AccountURL: record.AccountURL, Status: string(status),
			LocalPhase: record.Phase, LocalOnly: true,
		}
		if err := store.Close(); err != nil {
			return errGenericACMEAccount
		}
		store = nil
		return json.NewEncoder(output).Encode(local)
	}
	if !genericACMEOperationAllowed(operation, record.Phase) {
		return errGenericACMEAccount
	}
	roots, err := genericACMERoots(config.RootCAFile)
	if err != nil {
		return err
	}
	identity, err := genericACMEClientIdentity(config)
	if err != nil {
		return err
	}
	client, err := ca.NewGenericACMEClientWithContext(operationContext, ca.GenericACMEClientConfig{
		DirectoryURL: config.DirectoryURL, AccountKey: key,
		AllowedOrigins: config.AllowedOrigins, RootCAs: roots,
		ClientCertificate: identity, Timeout: timeout,
		AllowMissingAccountOrders: config.MTCIssuanceOnly,
	})
	if err != nil {
		if operationContext.Err() != nil {
			return operationContext.Err()
		}
		return errGenericACMEAccount
	}
	var response *acme.Account
	switch operation {
	case "register":
		response, err = registerGenericAccount(operationContext, client, store, &record, config)
	case "recover":
		if record.Phase == genericstate.RotationUncertain ||
			record.Phase == genericstate.RotationRetryable ||
			record.Phase == genericstate.RotationRejected {
			response, err = reconcileGenericAccountKey(operationContext, store,
				&record, config, timeout, roots, identity)
		} else {
			response, err = recoverGenericAccount(operationContext, client, store, &record)
		}
	case "show":
		response, err = readGenericAccount(operationContext, client, store, &record)
	case "update":
		response, err = updateGenericAccount(operationContext, client, store, &record, config.Contacts)
	case "deactivate":
		response, err = deactivateGenericAccount(operationContext, client, store, &record)
	case "key-change":
		response, err = changeGenericAccountKey(operationContext, client, store,
			&record, config, timeout, roots, identity)
	}
	if err != nil {
		return publicGenericAccountError(err)
	}
	completed := genericAccountOutput{
		AccountURL: record.AccountURL, Status: string(response.Status),
		Contacts: slices.Clone(response.Contact), OrdersURL: response.OrdersURL,
		LocalPhase: record.Phase,
	}
	if err := store.Close(); err != nil {
		return errGenericACMEAccount
	}
	store = nil
	return json.NewEncoder(output).Encode(completed)
}

func genericACMEOperationAllowed(operation string, phase genericstate.Phase) bool {
	switch operation {
	case "register":
		return phase == genericstate.Prepared
	case "recover":
		return phase != genericstate.Deactivated && phase != genericstate.Revoked
	case "key-change":
		return phase == genericstate.Active || phase == genericstate.RotationRetryable
	case "show", "update", "deactivate":
		return phase == genericstate.Active
	default:
		return false
	}
}

func publicGenericAccountError(err error) error {
	for _, public := range []error{
		errGenericACMEKeyChangeNotSent,
		errGenericACMEKeyChangeRejected,
		errGenericACMEKeyChangeRetryable,
		errGenericACMEKeyChangeAmbiguous,
	} {
		if errors.Is(err, public) {
			return public
		}
	}
	if errors.Is(err, errGenericACMEConfig) {
		return errGenericACMEConfig
	}
	if errors.Is(err, errGenericACMEDirectoryUnavailable) {
		return errGenericACMEDirectoryUnavailable
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return errGenericACMEInterrupted
	}
	var problem *ca.GenericACMEProblemError
	if errors.As(err, &problem) &&
		problem.Type == "urn:ietf:params:acme:error:userActionRequired" &&
		problem.HTTPStatus == 403 &&
		problem.TermsURL != "" && problem.InstanceURL != "" {
		return &genericACMEUserActionError{
			TermsURL: problem.TermsURL, InstanceURL: problem.InstanceURL,
		}
	}
	return errGenericACMEAccount
}

func loadGenericAccount(store *genericstate.Store, config genericACMEConfig,
	allowCreate bool,
) (*jose.JSONWebKey, genericstate.Record, error) {
	record, err := store.ReadRecord()
	if errors.Is(err, os.ErrNotExist) && allowCreate {
		encoded, keyErr := store.ReadKey()
		if errors.Is(keyErr, os.ErrNotExist) {
			encoded, _, keyErr = account.Generate()
			if keyErr == nil {
				keyErr = store.CreateKey(encoded)
			}
		}
		if keyErr != nil {
			clear(encoded)
			return nil, genericstate.Record{}, keyErr
		}
		defer clear(encoded)
		record = genericstate.Record{
			FormatVersion: 1, DirectoryURL: config.DirectoryURL,
			KeyDigest: genericstate.DigestKey(encoded), Phase: genericstate.Prepared,
		}
		if err := store.SaveRecord(record); err != nil {
			return nil, genericstate.Record{}, err
		}
		key, err := account.Parse(encoded)
		return key, record, err
	} else if err != nil {
		return nil, genericstate.Record{}, err
	}
	encoded, err := store.ReadSelectedKey(record)
	if err != nil {
		return nil, genericstate.Record{}, err
	}
	defer clear(encoded)
	if record.DirectoryURL != config.DirectoryURL ||
		record.KeyDigest != genericstate.DigestKey(encoded) {
		return nil, genericstate.Record{}, genericstate.ErrState
	}
	key, err := account.Parse(encoded)
	if err != nil {
		return nil, genericstate.Record{}, err
	}
	return key, record, nil
}

func registerGenericAccount(ctx context.Context, client *ca.ACMEClient, store *genericstate.Store,
	record *genericstate.Record, config genericACMEConfig,
) (*acme.Account, error) {
	if record.Phase != genericstate.Prepared {
		return nil, genericstate.ErrState
	}
	macKey, err := genericACMEEABKey(config.EABMACKeyFile)
	if err != nil {
		return nil, err
	}
	defer clear(macKey)
	directory, err := client.GetDirectory()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errGenericACMEDirectoryUnavailable
	}
	if validateRegistrationDirectory(config, directory) != nil {
		return nil, errGenericACMEConfig
	}
	record.Phase = genericstate.CreationUncertain
	if err := store.SaveRecord(*record); err != nil {
		return nil, err
	}
	response, err := client.RegisterGenericACMEAccountContext(ctx, ca.GenericACMERegistration{
		Contact: config.Contacts, AgreedTermsURL: config.TermsOfServiceURL,
		EABKeyID: config.EABKeyID, EABMACKey: macKey,
	})
	if err != nil {
		return nil, err
	}
	record.AccountURL = client.AccountURL()
	record.Phase = genericstate.Active
	if err := store.SaveRecord(*record); err != nil {
		return nil, err
	}
	return response, nil
}

func validateRegistrationDirectory(config genericACMEConfig,
	directory *acmeAPI.Directory,
) error {
	if directory == nil {
		return errGenericACMEConfig
	}
	terms := ""
	if directory.Meta != nil {
		terms = directory.Meta.TermsOfService
		if directory.Meta.ExternalAccountRequired &&
			(config.EABKeyID == "" || config.EABMACKeyFile == "") {
			return errGenericACMEConfig
		}
	}
	if config.TermsOfServiceURL != terms {
		return errGenericACMEConfig
	}
	return nil
}

func recoverGenericAccount(ctx context.Context, client *ca.ACMEClient, store *genericstate.Store,
	record *genericstate.Record,
) (*acme.Account, error) {
	if record.Phase == genericstate.Deactivated || record.Phase == genericstate.Revoked {
		return nil, genericstate.ErrState
	}
	response, err := client.RecoverExistingACMEAccountContext(ctx)
	if err != nil {
		return nil, err
	}
	if record.AccountURL != "" && client.AccountURL() != record.AccountURL {
		return nil, genericstate.ErrState
	}
	if record.AccountURL == "" {
		record.AccountURL = client.AccountURL()
	}
	if inactive, err := persistInactiveGenericAccount(store, record, response); err != nil {
		return nil, err
	} else if inactive {
		return response, nil
	}
	switch record.Phase {
	case genericstate.Prepared, genericstate.CreationUncertain:
		record.Phase = genericstate.Active
	case genericstate.UpdateUncertain:
		if !sameGenericContacts(response.Contact, record.Contacts) {
			return nil, genericstate.ErrState
		}
		record.Contacts = nil
		record.Phase = genericstate.Active
	case genericstate.DeactivationUncertain:
		return nil, genericstate.ErrState
	}
	if err := store.SaveRecord(*record); err != nil {
		return nil, err
	}
	return response, nil
}

func readGenericAccount(ctx context.Context, client *ca.ACMEClient, store *genericstate.Store,
	record *genericstate.Record,
) (*acme.Account, error) {
	if record.Phase != genericstate.Active {
		return nil, genericstate.ErrState
	}
	selected, err := recoverSelectedGenericAccount(ctx, client, record.AccountURL)
	if err != nil {
		return nil, err
	}
	if inactive, err := persistInactiveGenericAccount(store, record, selected); err != nil {
		return nil, err
	} else if inactive {
		return selected, nil
	}
	response, err := client.GetGenericACMEAccountContext(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := persistInactiveGenericAccount(store, record, response); err != nil {
		return nil, err
	}
	return response, nil
}

func updateGenericAccount(ctx context.Context, client *ca.ACMEClient, store *genericstate.Store,
	record *genericstate.Record, contacts []string,
) (*acme.Account, error) {
	if record.Phase != genericstate.Active || contacts == nil {
		return nil, genericstate.ErrState
	}
	if _, err := selectExistingGenericAccount(ctx, client, record.AccountURL); err != nil {
		return nil, err
	}
	record.Contacts = slices.Clone(contacts)
	record.Phase = genericstate.UpdateUncertain
	if err := store.SaveRecord(*record); err != nil {
		return nil, err
	}
	response, err := client.UpdateGenericACMEAccountContext(ctx, contacts)
	if err != nil {
		return nil, err
	}
	record.Contacts = nil
	record.Phase = genericstate.Active
	if err := store.SaveRecord(*record); err != nil {
		return nil, err
	}
	return response, nil
}

func deactivateGenericAccount(ctx context.Context, client *ca.ACMEClient, store *genericstate.Store,
	record *genericstate.Record,
) (*acme.Account, error) {
	if record.Phase != genericstate.Active {
		return nil, genericstate.ErrState
	}
	if _, err := selectExistingGenericAccount(ctx, client, record.AccountURL); err != nil {
		return nil, err
	}
	record.Phase = genericstate.DeactivationUncertain
	if err := store.SaveRecord(*record); err != nil {
		return nil, err
	}
	response, err := client.DeactivateGenericACMEAccountContext(ctx)
	if err != nil {
		return nil, err
	}
	record.Phase = genericstate.Deactivated
	if err := store.SaveRecord(*record); err != nil {
		return nil, err
	}
	return response, nil
}

func selectExistingGenericAccount(ctx context.Context, client *ca.ACMEClient,
	wantURL string,
) (*acme.Account, error) {
	response, err := recoverSelectedGenericAccount(ctx, client, wantURL)
	if err != nil {
		return nil, err
	}
	if response.Status != acme.StatusValid {
		return nil, genericstate.ErrState
	}
	return response, nil
}

func recoverSelectedGenericAccount(ctx context.Context, client *ca.ACMEClient,
	wantURL string,
) (*acme.Account, error) {
	if wantURL == "" {
		return nil, genericstate.ErrState
	}
	response, err := client.RecoverExistingACMEAccountContext(ctx)
	if err != nil {
		return nil, err
	}
	if client.AccountURL() != wantURL {
		return nil, genericstate.ErrState
	}
	return response, nil
}

func persistInactiveGenericAccount(store *genericstate.Store,
	record *genericstate.Record, response *acme.Account,
) (bool, error) {
	if response == nil {
		return false, genericstate.ErrState
	}
	switch response.Status {
	case acme.StatusValid:
		return false, nil
	case acme.StatusDeactivated:
		record.Phase = genericstate.Deactivated
	case acme.StatusRevoked:
		record.Phase = genericstate.Revoked
	default:
		return false, genericstate.ErrState
	}
	record.Contacts = nil
	if err := store.SaveRecord(*record); err != nil {
		return false, err
	}
	return true, nil
}

func sameGenericContacts(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	first := slices.Clone(a)
	second := slices.Clone(b)
	slices.Sort(first)
	slices.Sort(second)
	return slices.Equal(first, second)
}
