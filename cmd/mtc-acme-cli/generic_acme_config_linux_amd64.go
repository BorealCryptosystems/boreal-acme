// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/BorealCryptosystems/boreal-acme/internal/acmeflow"
	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
)

var errGenericACMEConfig = errors.New("invalid ACME account configuration")

type genericACMEConfig struct {
	DirectoryURL          string   `json:"directoryURL"`
	AllowedOrigins        []string `json:"allowedOrigins,omitempty"`
	StateDirectory        string   `json:"stateDirectory"`
	InstallDirectory      string   `json:"installDirectory,omitempty"`
	RetainGenerations     int      `json:"retainGenerations,omitempty"`
	RootCAFile            string   `json:"rootCAFile,omitempty"`
	CertRootCAFile        string   `json:"certificateRootCAFile,omitempty"`
	ClientCertificateFile string   `json:"clientCertificateFile,omitempty"`
	ClientKeyFile         string   `json:"clientKeyFile,omitempty"`
	TermsOfServiceURL     string   `json:"termsOfServiceURL,omitempty"`
	Contacts              []string `json:"contacts,omitempty"`
	EABKeyID              string   `json:"eabKeyID,omitempty"`
	EABMACKeyFile         string   `json:"eabMACKeyFile,omitempty"`
	Timeout               string   `json:"timeout"`
	MTCTrustConfig        string   `json:"mtcTrustConfig,omitempty"`
	MTCTrustAnchor        string   `json:"mtcTrustAnchor,omitempty"`
	MTCTrustIdentity      string   `json:"mtcTrustIdentity,omitempty"`
	MTCTrustProfile       string   `json:"mtcTrustProfile,omitempty"`
	MTCMaxPolicyBytes     int      `json:"mtcMaxPolicyBytes,omitempty"`
	MTCMaxCheckpointBytes int64    `json:"mtcMaxCheckpointBytes,omitempty"`
	MTCMaxLandmarkBytes   int64    `json:"mtcMaxLandmarkBytes,omitempty"`
	MTCMaxActiveLandmarks int      `json:"mtcMaxActiveLandmarks,omitempty"`
	MTCMaxTileRequests    int      `json:"mtcMaxTileRequests,omitempty"`
	MTCMaxEntryBytes      int64    `json:"mtcMaxEntryBytes,omitempty"`
	MTCMaxBundleBytes     int64    `json:"mtcMaxBundleBytes,omitempty"`
	MTCMaxCosignatures    int      `json:"mtcMaxCosignatures,omitempty"`
	MTCIssuanceOnly       bool     `json:"mtcIssuanceOnly,omitempty"`
	MTCDistributionTime   string   `json:"mtcDistributionTimeout,omitempty"`
	MTCMaxCheckpointAge   string   `json:"mtcMaxCheckpointAge,omitempty"`
	MTCMaxFutureSkew      string   `json:"mtcMaxFutureSkew,omitempty"`
	mtcProfile            bool
	mtcFieldsPresent      bool
	certRootsPresent      bool
}

const genericPolicyMTCProfile = "generic-policy-v1"

// Bound allocations for short entries independently of the DER byte limit.
// The default leaves room for 64 ML-DSA-44 signatures in a 256 KiB leaf.
const (
	defaultIssuanceOnlyCosignatures = 64
	maxIssuanceOnlyCosignatures     = 1024
)

func (config genericACMEConfig) genericMTCTrust() bool {
	return config.MTCTrustProfile == genericPolicyMTCProfile
}

func (config genericACMEConfig) openStore() (*genericstate.Store, error) {
	if config.mtcProfile {
		return genericstate.OpenMTCClient(config.StateDirectory)
	}
	return genericstate.Open(config.StateDirectory)
}

func loadACMEProfileConfig(path string, mtc bool) (genericACMEConfig,
	time.Duration, error,
) {
	config, timeout, err := loadGenericACMEConfig(path)
	if err != nil {
		return genericACMEConfig{}, 0, err
	}
	if !mtc {
		if config.mtcFieldsPresent {
			return genericACMEConfig{}, 0, errGenericACMEConfig
		}
		return config, timeout, nil
	}
	if config.InstallDirectory != "" || config.RetainGenerations != 0 ||
		config.certRootsPresent {
		return genericACMEConfig{}, 0, errGenericACMEConfig
	}
	if config.MTCIssuanceOnly {
		if config.MTCMaxBundleBytes <= 0 || config.MTCMaxBundleBytes > 1<<20 ||
			config.MTCTrustConfig != "" || config.MTCTrustAnchor != "" ||
			config.MTCTrustIdentity != "" || config.MTCTrustProfile != "" ||
			config.MTCMaxPolicyBytes != 0 || config.MTCMaxCheckpointBytes != 0 ||
			config.MTCMaxLandmarkBytes != 0 || config.MTCMaxActiveLandmarks != 0 ||
			config.MTCMaxTileRequests != 0 || config.MTCMaxEntryBytes != 0 ||
			config.MTCDistributionTime != "" || config.MTCMaxCheckpointAge != "" ||
			config.MTCMaxFutureSkew != "" {
			return genericACMEConfig{}, 0, errGenericACMEConfig
		}
		config.mtcProfile = true
		return config, timeout, nil
	}
	if !config.mtcFieldsPresent || !filepath.IsAbs(config.MTCTrustConfig) ||
		!filepath.IsAbs(config.MTCTrustAnchor) ||
		config.MTCTrustIdentity == "" || len(config.MTCTrustIdentity) > 256 ||
		config.MTCMaxPolicyBytes <= 0 || config.MTCMaxPolicyBytes > 1<<20 ||
		config.MTCMaxBundleBytes <= 0 || config.MTCMaxBundleBytes > 1<<20 {
		return genericACMEConfig{}, 0, errGenericACMEConfig
	}
	if config.MTCTrustProfile != "" && !config.genericMTCTrust() {
		return genericACMEConfig{}, 0, errGenericACMEConfig
	}
	if config.genericMTCTrust() {
		if config.MTCMaxCheckpointBytes != 0 || config.MTCMaxLandmarkBytes != 0 ||
			config.MTCMaxActiveLandmarks != 0 || config.MTCMaxTileRequests != 0 ||
			config.MTCMaxEntryBytes != 0 || config.MTCDistributionTime != "" ||
			config.MTCMaxCheckpointAge != "" || config.MTCMaxFutureSkew != "" {
			return genericACMEConfig{}, 0, errGenericACMEConfig
		}
	} else if config.MTCMaxCheckpointBytes <= 0 || config.MTCMaxCheckpointBytes > 1<<20 ||
		config.MTCMaxLandmarkBytes <= 0 || config.MTCMaxLandmarkBytes > 8<<20 ||
		config.MTCMaxActiveLandmarks <= 0 || config.MTCMaxActiveLandmarks > 1024 ||
		config.MTCMaxTileRequests <= 0 || config.MTCMaxTileRequests > 32768 ||
		config.MTCMaxEntryBytes <= 0 || config.MTCMaxEntryBytes > 64<<20 {
		return genericACMEConfig{}, 0, errGenericACMEConfig
	}
	for _, character := range config.MTCTrustIdentity {
		if character <= ' ' || character >= 0x7f {
			return genericACMEConfig{}, 0, errGenericACMEConfig
		}
	}
	if !config.genericMTCTrust() {
		for _, value := range []string{config.MTCDistributionTime,
			config.MTCMaxCheckpointAge, config.MTCMaxFutureSkew} {
			parsed, err := time.ParseDuration(value)
			if err != nil || parsed <= 0 || parsed > 24*time.Hour {
				return genericACMEConfig{}, 0, errGenericACMEConfig
			}
		}
	}
	config.mtcProfile = true
	return config, timeout, nil
}

func loadGenericACMEConfig(path string) (genericACMEConfig, time.Duration, error) {
	data, err := readOwnerFile(path, 16<<10)
	if err != nil {
		return genericACMEConfig{}, 0, errGenericACMEConfig
	}
	defer clear(data)
	if !uniqueConfigFields(data) || !genericACMEConfigFields(data) {
		return genericACMEConfig{}, 0, errGenericACMEConfig
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var config genericACMEConfig
	if decoder.Decode(&config) != nil || decoder.Decode(new(any)) != io.EOF {
		return genericACMEConfig{}, 0, errGenericACMEConfig
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(data, &raw) != nil {
		return genericACMEConfig{}, 0, errGenericACMEConfig
	}
	for name := range raw {
		if strings.HasPrefix(name, "mtc") {
			config.mtcFieldsPresent = true
		}
	}
	if _, present := raw["mtcMaxCosignatures"]; present {
		if !config.MTCIssuanceOnly || config.MTCMaxCosignatures < 1 ||
			config.MTCMaxCosignatures > maxIssuanceOnlyCosignatures {
			return genericACMEConfig{}, 0, errGenericACMEConfig
		}
	} else if config.MTCIssuanceOnly {
		config.MTCMaxCosignatures = defaultIssuanceOnlyCosignatures
	}
	_, config.certRootsPresent = raw["certificateRootCAFile"]
	if config.certRootsPresent && config.CertRootCAFile == "" {
		return genericACMEConfig{}, 0, errGenericACMEConfig
	}
	timeout, err := time.ParseDuration(config.Timeout)
	if err != nil || timeout <= 0 || timeout > 10*time.Minute ||
		!filepath.IsAbs(config.StateDirectory) || !validGenericACMEDirectoryURL(config.DirectoryURL) ||
		!validACMETermsURL(config.TermsOfServiceURL) ||
		len(config.AllowedOrigins) > 16 || len(config.Contacts) > 10 ||
		(config.ClientCertificateFile == "") != (config.ClientKeyFile == "") ||
		(config.EABKeyID == "") != (config.EABMACKeyFile == "") {
		return genericACMEConfig{}, 0, errGenericACMEConfig
	}
	for _, value := range []string{config.RootCAFile, config.CertRootCAFile,
		config.ClientCertificateFile,
		config.ClientKeyFile, config.EABMACKeyFile} {
		if value != "" && !filepath.IsAbs(value) {
			return genericACMEConfig{}, 0, errGenericACMEConfig
		}
	}
	if config.InstallDirectory == "" {
		if config.RetainGenerations != 0 {
			return genericACMEConfig{}, 0, errGenericACMEConfig
		}
	} else {
		if !filepath.IsAbs(config.InstallDirectory) ||
			filepath.Clean(config.InstallDirectory) != config.InstallDirectory {
			return genericACMEConfig{}, 0, errGenericACMEConfig
		}
		if config.RetainGenerations == 0 {
			config.RetainGenerations = 2
		}
		if config.RetainGenerations < 2 || config.RetainGenerations > 32 {
			return genericACMEConfig{}, 0, errGenericACMEConfig
		}
	}
	for _, value := range config.Contacts {
		if value == "" || len(value) > 512 || !validGenericACMEContact(value) {
			return genericACMEConfig{}, 0, errGenericACMEConfig
		}
	}
	for _, origin := range config.AllowedOrigins {
		if !acmeflow.ValidAdditionalOrigin(origin) {
			return genericACMEConfig{}, 0, errGenericACMEConfig
		}
	}
	if len(config.EABKeyID) > 256 {
		return genericACMEConfig{}, 0, errGenericACMEConfig
	}
	for _, character := range []byte(config.EABKeyID) {
		if character < 0x20 || character > 0x7e {
			return genericACMEConfig{}, 0, errGenericACMEConfig
		}
	}
	return config, timeout, nil
}

func validGenericACMEDirectoryURL(value string) bool {
	return acmeflow.ValidDirectoryURL(value)
}

func validACMETermsURL(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > 2048 || strings.Contains(value, "\\") ||
		strings.IndexFunc(value, func(r rune) bool { return r <= ' ' || r >= 0x7f }) >= 0 {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil ||
		parsed.Opaque != "" || parsed.String() != value ||
		strings.IndexFunc(parsed.Fragment, func(r rune) bool { return r < ' ' || r == 0x7f }) >= 0 {
		return false
	}
	parsed.Fragment = ""
	parsed.RawFragment = ""
	return acmeflow.ValidDirectoryURL(parsed.String())
}

func validGenericACMEContact(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Fragment != "" {
		return false
	}
	return !strings.EqualFold(parsed.Scheme, "mailto") ||
		(parsed.Opaque != "" && parsed.RawQuery == "" && !parsed.ForceQuery &&
			!strings.Contains(parsed.Opaque, ","))
}

func genericACMEConfigFields(data []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return false
	}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return false
		}
		switch name {
		case "directoryURL", "allowedOrigins", "stateDirectory", "rootCAFile",
			"certificateRootCAFile",
			"installDirectory", "retainGenerations",
			"clientCertificateFile", "clientKeyFile", "termsOfServiceURL",
			"contacts", "eabKeyID", "eabMACKeyFile", "timeout",
			"mtcTrustConfig", "mtcTrustAnchor", "mtcTrustIdentity", "mtcTrustProfile",
			"mtcMaxPolicyBytes", "mtcMaxCheckpointBytes", "mtcMaxLandmarkBytes",
			"mtcMaxActiveLandmarks", "mtcMaxTileRequests", "mtcMaxEntryBytes",
			"mtcMaxBundleBytes", "mtcMaxCosignatures", "mtcIssuanceOnly",
			"mtcDistributionTimeout", "mtcMaxCheckpointAge", "mtcMaxFutureSkew":
		default:
			return false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
	}
	return true
}

func genericACMERoots(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	data, err := readOwnerFile(path, 1<<20)
	if err != nil {
		return nil, errGenericACMEConfig
	}
	defer clear(data)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, errGenericACMEConfig
	}
	return roots, nil
}

func genericACMEClientIdentity(config genericACMEConfig) (*tls.Certificate, error) {
	if config.ClientCertificateFile == "" {
		return nil, nil
	}
	certificatePEM, err := readOwnerFile(config.ClientCertificateFile, 1<<20)
	if err != nil {
		return nil, errGenericACMEConfig
	}
	defer clear(certificatePEM)
	keyPEM, err := readOwnerFile(config.ClientKeyFile, 64<<10)
	if err != nil {
		return nil, errGenericACMEConfig
	}
	defer clear(keyPEM)
	identity, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		return nil, errGenericACMEConfig
	}
	return &identity, nil
}

func genericACMEEABKey(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	data, err := readOwnerFile(path, 1024)
	if err != nil {
		return nil, errGenericACMEConfig
	}
	if len(data) < 32 {
		clear(data)
		return nil, errGenericACMEConfig
	}
	return data, nil
}
