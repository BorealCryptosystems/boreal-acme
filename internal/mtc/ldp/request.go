// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package ldp

import (
	"net/url"
	"strconv"

	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/merkle"
)

// RequestURL appends exactly one canonical st and ed parameter to an
// operator-approved base URI. ParseBaseURI alone does not approve an origin.
func RequestURL(baseURI string, maxURIBytes int,
	subtree merkle.Interval,
) (*url.URL, error) {
	if subtree.Start == subtree.End || subtree.End > maxUint48 ||
		!merkle.ValidSubtree(subtree.Start, subtree.End) {
		return nil, ErrEncoding
	}
	base, err := ParseBaseURI(baseURI, maxURIBytes)
	if err != nil {
		return nil, err
	}
	base.RawQuery = "st=" + strconv.FormatUint(subtree.Start, 10) +
		"&ed=" + strconv.FormatUint(subtree.End, 10)
	if len(base.String()) > maxURIBytes {
		return nil, ErrLimit
	}
	return base, nil
}
