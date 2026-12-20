// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/subject"
)

var errConfig = errors.New("invalid MTC CLI configuration")

// Config is an owner-only local file, with no private key material. All
// network and memory bounds are explicit to make deployments reviewable.
type config struct {
	DirectoryURL        string   `json:"directoryURL"`
	TermsOfServiceURL   string   `json:"termsOfServiceURL,omitempty"`
	Contacts            []string `json:"contacts,omitempty"`
	EABKeyID            string   `json:"eabKeyID,omitempty"`
	EABMACKeyFile       string   `json:"eabMACKeyFile,omitempty"`
	AllowedOrigins      []string `json:"allowedOrigins,omitempty"`
	MTCLifecycle        string   `json:"mtcLifecycle,omitempty"`
	Domain              string   `json:"domain"`
	CARoot              string   `json:"caRoot"`
	ControlSocket       string   `json:"controlSocket"`
	StateDirectory      string   `json:"stateDirectory"`
	TrustConfig         string   `json:"trustConfig"`
	TrustAnchor         string   `json:"trustAnchor"`
	TrustIdentity       string   `json:"trustIdentity"`
	MaxPolicyBytes      int      `json:"maxPolicyBytes"`
	MaxCheckpointBytes  int64    `json:"maxCheckpointBytes"`
	MaxLandmarkBytes    int64    `json:"maxLandmarkBytes"`
	MaxActiveLandmarks  int      `json:"maxActiveLandmarks"`
	MaxTileRequests     int      `json:"maxTileRequests"`
	MaxEntryBytes       int64    `json:"maxEntryBytes"`
	MaxOrderBytes       int64    `json:"maxOrderBytes"`
	MaxBundleBytes      int64    `json:"maxBundleBytes"`
	MaxProofBytes       int64    `json:"maxProofBytes"`
	MaxProofHeaderBytes int64    `json:"maxProofHeaderBytes"`
	ProofLifetime       string   `json:"proofLifetime"`
	DistributionTime    string   `json:"distributionTimeout"`
	MaxCheckpointAge    string   `json:"maxCheckpointAge"`
	MaxFutureSkew       string   `json:"maxFutureSkew"`
	ControlTime         string   `json:"controlTimeout"`
	ACMETime            string   `json:"acmeTimeout"`
	OperationTime       string   `json:"operationTimeout"`
	PollInterval        string   `json:"pollInterval"`
	ChallengeLifetime   string   `json:"challengeLifetime"`
	RetryInterval       string   `json:"retryInterval"`
	MaxRetryAfter       string   `json:"maxRetryAfter"`
}

type durations struct {
	distribution, checkpointAge, futureSkew          time.Duration
	control, acme, operation, poll, challenge, retry time.Duration
	proof                                            time.Duration
	maxRetryAfter                                    time.Duration
}

func loadConfig(path string) (config, durations, error) {
	input, err := readOwnerFile(path, 16<<10)
	if err != nil {
		return config{}, durations{}, errConfig
	}
	defer clear(input)
	if !uniqueConfigFields(input) {
		return config{}, durations{}, errConfig
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	var value config
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF {
		return config{}, durations{}, errConfig
	}
	terms := []*string{&value.DistributionTime, &value.MaxCheckpointAge,
		&value.MaxFutureSkew, &value.ControlTime, &value.ACMETime,
		&value.OperationTime, &value.PollInterval,
		&value.ChallengeLifetime, &value.RetryInterval,
		&value.ProofLifetime}
	parsed := make([]time.Duration, len(terms))
	for index, term := range terms {
		parsed[index], err = time.ParseDuration(*term)
		if err != nil || parsed[index] < 0 ||
			parsed[index] == 0 && index != 2 {
			return config{}, durations{}, errConfig
		}
	}
	maxRetryAfter, err := time.ParseDuration(value.MaxRetryAfter)
	if err != nil || maxRetryAfter <= 0 || maxRetryAfter < parsed[8] {
		return config{}, durations{}, errConfig
	}
	if !acmeflow.ValidDirectoryURL(value.DirectoryURL) ||
		!validACMETermsURL(value.TermsOfServiceURL) ||
		len(value.Contacts) > 10 || len(value.AllowedOrigins) > 16 ||
		(value.MTCLifecycle != "" && value.MTCLifecycle != "bigfoot-v1") ||
		(value.EABKeyID == "") != (value.EABMACKeyFile == "") ||
		value.EABMACKeyFile != "" && !filepath.IsAbs(value.EABMACKeyFile) ||
		len(value.EABKeyID) > 256 ||
		!subject.ValidDomain(value.Domain) ||
		value.TrustIdentity == "" ||
		!filepath.IsAbs(value.CARoot) ||
		!filepath.IsAbs(value.ControlSocket) ||
		!filepath.IsAbs(value.StateDirectory) ||
		!filepath.IsAbs(value.TrustConfig) ||
		!filepath.IsAbs(value.TrustAnchor) ||
		value.MaxPolicyBytes <= 0 || value.MaxPolicyBytes > 1<<20 ||
		value.MaxCheckpointBytes <= 0 || value.MaxCheckpointBytes > 1<<20 ||
		value.MaxLandmarkBytes <= 0 || value.MaxLandmarkBytes > 8<<20 ||
		value.MaxActiveLandmarks <= 0 || value.MaxActiveLandmarks > 1024 ||
		value.MaxTileRequests <= 0 || value.MaxTileRequests > 32768 ||
		value.MaxEntryBytes <= 0 || value.MaxEntryBytes > 64<<20 ||
		value.MaxOrderBytes <= 0 || value.MaxOrderBytes > 1<<20 ||
		value.MaxBundleBytes <= 0 || value.MaxBundleBytes > 1<<20 ||
		value.MaxProofBytes <= 0 || value.MaxProofBytes > 1<<20 ||
		value.MaxProofHeaderBytes <= 0 ||
		value.MaxProofHeaderBytes > value.MaxProofBytes ||
		parsed[3] > time.Minute || parsed[4] > time.Minute ||
		parsed[5] > 24*time.Hour || parsed[6] > time.Minute ||
		parsed[7] > 10*time.Minute || parsed[8] > time.Hour ||
		parsed[9] > 10*time.Minute || parsed[9]%time.Second != 0 {
		return config{}, durations{}, errConfig
	}
	for _, contact := range value.Contacts {
		if contact == "" || len(contact) > 512 || !validGenericACMEContact(contact) {
			return config{}, durations{}, errConfig
		}
	}
	for _, origin := range value.AllowedOrigins {
		if !acmeflow.ValidAdditionalOrigin(origin) {
			return config{}, durations{}, errConfig
		}
	}
	for _, character := range []byte(value.EABKeyID) {
		if character < 0x20 || character > 0x7e {
			return config{}, durations{}, errConfig
		}
	}
	return value, durations{
		distribution: parsed[0], checkpointAge: parsed[1],
		futureSkew: parsed[2], control: parsed[3], acme: parsed[4],
		operation: parsed[5], poll: parsed[6], challenge: parsed[7],
		retry: parsed[8], proof: parsed[9],
		maxRetryAfter: maxRetryAfter,
	}, nil
}

func uniqueConfigFields(input []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(input))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return false
		}
		seen[name] = true
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
	}
	end, err := decoder.Token()
	return err == nil && end == json.Delim('}') &&
		decoder.Decode(new(any)) == io.EOF
}

func readOwnerFile(path string, maximum int) ([]byte, error) {
	if maximum <= 0 || maximum > 1<<20 {
		return nil, errConfig
	}
	data, err := readGenericLocalFile(path, maximum, true)
	if err != nil {
		return nil, errConfig
	}
	return data, nil
}
