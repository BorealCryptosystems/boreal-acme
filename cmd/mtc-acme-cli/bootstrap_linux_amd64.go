// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

// bootstrapTrust binds the first generic CA policy to an identity, version
// and digest authenticated out of band. HTTPS download alone is insufficient.
func bootstrapTrust(args []string) error {
	path, policyPath, digestText, version, err := parseTrustBootstrapArgs(args)
	if err != nil {
		return err
	}
	config, _, err := loadConfig(path)
	if err != nil {
		return err
	}
	return applyTrustBootstrap(config.TrustConfig, config.TrustAnchor,
		config.TrustIdentity, config.MaxPolicyBytes, policyPath,
		digestText, version,
		transport.ValidatePublicTrustPolicyForIdentity(config.TrustIdentity,
			version, config.MaxPolicyBytes))
}

func bootstrapMTCClientTrust(args []string) error {
	path, policyPath, digestText, version, err := parseTrustBootstrapArgs(args)
	if err != nil {
		return err
	}
	config, _, err := loadACMEProfileConfig(path, true)
	if err != nil {
		return err
	}
	return applyTrustBootstrap(config.MTCTrustConfig, config.MTCTrustAnchor,
		config.MTCTrustIdentity, config.MTCMaxPolicyBytes, policyPath,
		digestText, version, mtcClientTrustValidator(config, version))
}

// updateMTCClientTrust changes only an established trust domain. The policy
// bytes, digest and version are supplied by the operator through an independent
// authenticated channel; the ACME server never selects new trust material.
func updateMTCClientTrust(args []string) error {
	path, policyPath, digestText, version, err := parseTrustBootstrapArgs(args)
	if err != nil {
		return err
	}
	config, _, err := loadACMEProfileConfig(path, true)
	if err != nil {
		return err
	}
	for _, statePath := range []string{config.MTCTrustConfig,
		config.MTCTrustAnchor} {
		if !existingPrivateTrustFile(statePath) {
			return truststate.ErrState
		}
	}
	return applyTrustUpdate(config.MTCTrustConfig, config.MTCTrustAnchor,
		config.MTCTrustIdentity, config.MTCMaxPolicyBytes, policyPath,
		digestText, version, mtcClientTrustValidator(config, version))
}

func existingPrivateTrustFile(path string) bool {
	parent := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent {
		return false
	}
	parentInfo, err := os.Lstat(parent)
	if err != nil || !parentInfo.IsDir() || parentInfo.Mode().Perm()&0022 != 0 {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() ||
		info.Mode().Perm()&0077 != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Getuid()) && stat.Nlink == 1
}

func mtcClientTrustValidator(config genericACMEConfig,
	version uint64,
) truststate.Validator {
	if config.genericMTCTrust() {
		return transport.ValidateGenericTrustPolicyForIdentity(
			config.MTCTrustIdentity, version, config.MTCMaxPolicyBytes)
	}
	return transport.ValidatePublicTrustPolicyForIdentity(
		config.MTCTrustIdentity, version, config.MTCMaxPolicyBytes)
}

func parseTrustBootstrapArgs(args []string) (configPath, policyPath,
	digestText string, version uint64, result error,
) {
	flags := flag.NewFlagSet("bootstrap-trust", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&configPath, "config", "", "owner-only CLI config file")
	flags.StringVar(&policyPath, "policy-file", "", "out-of-band policy file")
	flags.StringVar(&digestText, "policy-digest", "", "pinned SHA-256 lowercase hex")
	flags.Uint64Var(&version, "policy-version", 0, "pinned policy version")
	if flags.Parse(args) != nil || flags.NArg() != 0 ||
		configPath == "" || policyPath == "" || version == 0 {
		return "", "", "", 0, errConfig
	}
	return configPath, policyPath, digestText, version, nil
}

func applyTrustBootstrap(trustConfig, trustAnchor, identity string,
	maxPolicyBytes int, policyPath, digestText string, version uint64,
	validate truststate.Validator,
) error {
	policy, expected, err := readPinnedTrustPolicy(policyPath, digestText,
		maxPolicyBytes)
	if err != nil {
		return err
	}
	defer clear(policy)
	state, err := truststate.Open(trustConfig, trustAnchor,
		identity, maxPolicyBytes)
	if err != nil {
		return err
	}
	defer state.Close()
	return state.Bootstrap(version, expected, policy, validate)
}

func applyTrustUpdate(trustConfig, trustAnchor, identity string,
	maxPolicyBytes int, policyPath, digestText string, version uint64,
	validate truststate.Validator,
) (result error) {
	policy, _, err := readPinnedTrustPolicy(policyPath, digestText,
		maxPolicyBytes)
	if err != nil {
		return err
	}
	defer clear(policy)
	state, err := truststate.Open(trustConfig, trustAnchor,
		identity, maxPolicyBytes)
	if err != nil {
		return err
	}
	defer func() {
		result = errors.Join(result, state.Close())
	}()
	return state.ApplyAuthenticated(version, policy, validate)
}

func readPinnedTrustPolicy(policyPath, digestText string,
	maxPolicyBytes int,
) ([]byte, [sha256.Size]byte, error) {
	var expected [sha256.Size]byte
	digest, err := hex.DecodeString(digestText)
	if err != nil || len(digest) != sha256.Size ||
		hex.EncodeToString(digest) != digestText {
		return nil, expected, errors.New("invalid pinned trust policy digest")
	}
	policy, err := readOwnerFile(policyPath, maxPolicyBytes)
	if err != nil {
		return nil, expected, err
	}
	copy(expected[:], digest)
	if sha256.Sum256(policy) != expected {
		clear(policy)
		return nil, expected,
			errors.New("trust policy does not match pinned digest")
	}
	return policy, expected, nil
}
