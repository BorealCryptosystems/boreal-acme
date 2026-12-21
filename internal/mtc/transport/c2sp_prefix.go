// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package transport

import (
	"crypto/x509"
	"encoding/asn1"
)

// C2SPPrefixURLObjectID returns the mtc-tlog v0.2.0 CA extension identifier.
func C2SPPrefixURLObjectID() asn1.ObjectIdentifier {
	return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2}
}

// HasC2SPPrefixURL checks the complete SEQUENCE OF IA5String in a CA
// certificate. A malformed entry, a critical or repeated extension, or a
// noncanonical URL invalidates the whole extension even if another entry
// contains the requested prefix. Callers bound the certificate DER before
// parsing it into the supplied x509.Certificate.
func HasC2SPPrefixURL(issuer *x509.Certificate, prefix string) bool {
	if issuer == nil || !issuer.IsCA || !canonicalPublicURL(prefix, true) {
		return false
	}
	seen := false
	found := false
	for _, extension := range issuer.Extensions {
		if !extension.Id.Equal(C2SPPrefixURLObjectID()) {
			continue
		}
		if seen || extension.Critical {
			return false
		}
		seen = true
		var sequence asn1.RawValue
		rest, err := asn1.Unmarshal(extension.Value, &sequence)
		if err != nil || len(rest) != 0 || sequence.Class != 0 ||
			sequence.Tag != asn1.TagSequence || !sequence.IsCompound ||
			len(sequence.Bytes) == 0 {
			return false
		}
		for content := sequence.Bytes; len(content) != 0; {
			var item asn1.RawValue
			content, err = asn1.Unmarshal(content, &item)
			if err != nil || item.Class != 0 || item.Tag != asn1.TagIA5String ||
				item.IsCompound || len(item.Bytes) == 0 {
				return false
			}
			for _, octet := range item.Bytes {
				if octet > 0x7f {
					return false
				}
			}
			url := string(item.Bytes)
			if !canonicalPublicURL(url, true) {
				return false
			}
			found = found || url == prefix
		}
	}
	return seen && found
}
