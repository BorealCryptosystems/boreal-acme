//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"testing"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
)

func TestGenericKeyChangeCommandStaysInGenericProfile(t *testing.T) {
	operation, path, err := parseGenericAccountArgs([]string{
		"account", "key-change", "--config=/tmp/generic.json",
	})
	if err != nil || operation != "key-change" || path != "/tmp/generic.json" {
		t.Fatalf("generic key-change command rejected: %q %q %v", operation, path, err)
	}
	if _, _, err := parseAccountArgs([]string{
		"account", "key-change", "--config=/tmp/mtc.json",
	}); err == nil {
		t.Fatal("generic key-change command became available to the MTC profile")
	}
	for _, args := range [][]string{
		{"account", "key-change"},
		{"account", "key-change", "--config=/tmp/generic.json", "extra"},
	} {
		if _, _, err := parseGenericAccountArgs(args); err == nil {
			t.Fatalf("malformed key-change command accepted: %q", args)
		}
	}
}

func TestGenericKeyRotationRequiresOneAcceptedKey(t *testing.T) {
	for _, test := range []struct {
		newAccepted bool
		oldAccepted bool
		want        keyRotationDecision
	}{
		{true, false, rotationConfirmed},
		{false, true, rotationOldKeyOnly},
		{true, true, rotationAmbiguous},
		{false, false, rotationAmbiguous},
	} {
		if got := classifyKeyRotation(test.newAccepted, test.oldAccepted); got != test.want {
			t.Fatalf("key acceptance %t/%t decided %d", test.newAccepted, test.oldAccepted, got)
		}
	}
	if !genericACMEOperationAllowed("recover", genericstate.RotationUncertain) ||
		!genericACMEOperationAllowed("key-change", genericstate.RotationRetryable) ||
		genericACMEOperationAllowed("key-change", genericstate.RotationUncertain) ||
		genericACMEOperationAllowed("deactivate", genericstate.RotationRetryable) ||
		genericACMEOperationAllowed("show", genericstate.RotationCleanup) {
		t.Fatal("rotation phase admitted a conflicting mutation")
	}
}

func TestGenericKeyRejectionMustBeTypedAccountAbsence(t *testing.T) {
	if !accountKeyRejected(&ca.GenericACMEProblemError{
		HTTPStatus: 400, Type: "urn:ietf:params:acme:error:accountDoesNotExist",
	}) {
		t.Fatal("accountDoesNotExist was not recognized")
	}
	for _, err := range []error{
		errors.New("network unavailable"),
		&ca.GenericACMEProblemError{
			HTTPStatus: 403, Type: "urn:ietf:params:acme:error:unauthorized",
		},
		&ca.GenericACMEProblemError{
			HTTPStatus: 500, Type: "urn:ietf:params:acme:error:accountDoesNotExist",
		},
	} {
		if accountKeyRejected(err) {
			t.Fatalf("ambiguous error was treated as key rejection: %v", err)
		}
	}
}
