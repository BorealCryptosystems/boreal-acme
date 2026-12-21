// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package transport

import (
	"crypto/tls"
	"errors"
	"math"
	"net/http"
	"net/url"
	"time"
)

var ErrRemote = errors.New("mtc rpc: remote service unavailable")

type ClientOptions struct {
	Timeout          time.Duration
	MaxRequestBytes  int64
	MaxResponseBytes int64
}

type Client struct {
	base string
	http *http.Client
}

// NewPublicClient pins a C2SP HTTPS prefix without a client certificate.
// Trust roots are supplied independently by the relying party. It does not
// use a proxy or follow redirects; the prefix cannot change on the wire.
func NewPublicClient(prefixURL string, tlsConfig *tls.Config,
	options ClientOptions,
) (*Client, error) {
	parsed, err := url.Parse(prefixURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.RawPath != "" || parsed.Opaque != "" ||
		parsed.String() != prefixURL || tlsConfig == nil ||
		tlsConfig.InsecureSkipVerify || tlsConfig.RootCAs == nil ||
		options.Timeout <= 0 || options.MaxRequestBytes <= 0 ||
		options.MaxResponseBytes <= 0 || options.MaxResponseBytes == math.MaxInt64 {
		return nil, errInput
	}
	if !canonicalPublicURL(prefixURL, true) ||
		len(tlsConfig.Certificates) != 0 ||
		tlsConfig.GetClientCertificate != nil {
		return nil, errInput
	}
	clone := tlsConfig.Clone()
	if clone.MinVersion < tls.VersionTLS13 {
		clone.MinVersion = tls.VersionTLS13
	}
	return &Client{
		base: prefixURL,
		http: &http.Client{
			Timeout: options.Timeout,
			Transport: &http.Transport{
				TLSClientConfig: clone,
				Proxy:           nil,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}
