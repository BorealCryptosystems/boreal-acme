// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"

	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
	"github.com/BorealCryptosystems/boreal-acme/internal/state"
)

var errMTCAccount = errors.New("MTC ACME account is absent, uncertain or inconsistent")
var errMTCStateUnavailable = errors.New("MTC local state unavailable or locked; operator action required")

func runMTCAccount(ctx context.Context, args []string, output io.Writer) (result error) {
	if ctx == nil || output == nil {
		return errMTCAccount
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	operation, path, err := parseAccountArgs(args)
	if err != nil {
		return errGenericACMEConfig
	}
	config, limits, err := loadConfig(path)
	if err != nil {
		return err
	}
	mtcStore, err := state.Open(config.StateDirectory)
	if err != nil {
		return errMTCStateUnavailable
	}
	defer func() { result = errors.Join(result, mtcStore.Close()) }()
	accountPath, err := mtcStore.AccountDirectory(operation == "register")
	if err != nil {
		return errMTCAccount
	}
	accountConfig := genericACMEConfig{
		DirectoryURL:      config.DirectoryURL,
		AllowedOrigins:    config.AllowedOrigins,
		StateDirectory:    accountPath,
		RootCAFile:        config.CARoot,
		TermsOfServiceURL: config.TermsOfServiceURL,
		Contacts:          config.Contacts,
		EABKeyID:          config.EABKeyID,
		EABMACKeyFile:     config.EABMACKeyFile,
	}
	return runACMEAccountOperation(ctx, operation, output, accountConfig,
		limits.acme, genericstate.OpenMTCAccount)
}
