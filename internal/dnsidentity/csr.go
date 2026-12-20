// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package dnsidentity projects the exact DNS identity of a signed ACME CSR.
package dnsidentity

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net"
	"slices"
	"strings"
)

var ErrCSR = errors.New("ACME CSR DNS identity is invalid")

var sanExtensionOID = asn1.ObjectIdentifier{2, 5, 29, 17}
var commonNameOID = asn1.ObjectIdentifier{2, 5, 4, 3}
var extensionRequestOID = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}

// CSRNames returns the DNS identifiers encoded in the SAN extension and the
// single Common Name. A name present in both places appears once. Unknown
// GeneralName forms are rejected before any ACME order is created.
func CSRNames(csr *x509.CertificateRequest) ([]string, error) {
	if csr == nil || len(csr.Raw) == 0 || len(csr.Raw) > 1<<20 ||
		csr.CheckSignature() != nil || len(csr.DNSNames) > 100 ||
		len(csr.IPAddresses) != 0 || len(csr.EmailAddresses) != 0 ||
		len(csr.URIs) != 0 || !validSubject(csr) ||
		!exactCSRExtensions(csr) || !validGeneralNames(csr) {
		return nil, ErrCSR
	}
	seen := make(map[string]bool, len(csr.DNSNames))
	names := make([]string, 0, len(csr.DNSNames))
	for _, name := range csr.DNSNames {
		if !ValidName(name) || seen[name] {
			return nil, ErrCSR
		}
		seen[name] = true
		names = append(names, name)
	}
	if commonName := csr.Subject.CommonName; commonName != "" && !seen[commonName] {
		if len(names) == 100 {
			return nil, ErrCSR
		}
		names = append(names, commonName)
	}
	if len(names) == 0 {
		return nil, ErrCSR
	}
	return names, nil
}

// Go's CSR parser can skip malformed attributes and only uses the first
// extensionRequest value. Inspect every signed attribute before trusting its
// Extensions projection so a hidden second SAN cannot escape comparison.
func exactCSRExtensions(csr *x509.CertificateRequest) bool {
	var info struct {
		Version       int
		Subject       asn1.RawValue
		PublicKey     asn1.RawValue
		RawAttributes []asn1.RawValue `asn1:"tag:0"`
	}
	rest, err := asn1.Unmarshal(csr.RawTBSCertificateRequest, &info)
	if err != nil || len(rest) != 0 {
		return false
	}
	found := false
	for _, raw := range info.RawAttributes {
		var attribute struct {
			ID     asn1.ObjectIdentifier
			Values []asn1.RawValue `asn1:"set"`
		}
		rest, err := asn1.Unmarshal(raw.FullBytes, &attribute)
		if err != nil || len(rest) != 0 {
			return false
		}
		if !attribute.ID.Equal(extensionRequestOID) {
			continue
		}
		if found || len(attribute.Values) != 1 {
			return false
		}
		found = true
		var extensions []pkix.Extension
		rest, err = asn1.Unmarshal(attribute.Values[0].FullBytes,
			&extensions)
		if err != nil || len(rest) != 0 ||
			len(extensions) != len(csr.Extensions) {
			return false
		}
		for index, extension := range extensions {
			projected := csr.Extensions[index]
			if !extension.Id.Equal(projected.Id) ||
				extension.Critical != projected.Critical ||
				!bytes.Equal(extension.Value, projected.Value) {
				return false
			}
		}
	}
	return found || len(csr.Extensions) == 0
}

func validSubject(csr *x509.CertificateRequest) bool {
	count := 0
	for _, attribute := range csr.Subject.Names {
		if !attribute.Type.Equal(commonNameOID) {
			continue
		}
		value, ok := attribute.Value.(string)
		if !ok || value != csr.Subject.CommonName {
			return false
		}
		count++
	}
	return count <= 1 && (count == 1) == (csr.Subject.CommonName != "") &&
		(csr.Subject.CommonName == "" || ValidName(csr.Subject.CommonName))
}

func validGeneralNames(csr *x509.CertificateRequest) bool {
	names, found, err := parseRawDNSNames(csr.Extensions, true)
	if err != nil {
		return false
	}
	if !found {
		return len(csr.DNSNames) == 0
	}
	return len(names) != 0 && slices.Equal(names, csr.DNSNames)
}

func parseRawDNSNames(extensions []pkix.Extension,
	requireCanonical bool,
) ([]string, bool, error) {
	found := false
	var names []string
	for _, extension := range extensions {
		if !extension.Id.Equal(sanExtensionOID) {
			continue
		}
		if found {
			return nil, false, ErrCSR
		}
		found = true
		var sequence asn1.RawValue
		rest, err := asn1.Unmarshal(extension.Value, &sequence)
		if err != nil || len(rest) != 0 || sequence.Class != 0 ||
			sequence.Tag != asn1.TagSequence || !sequence.IsCompound {
			return nil, false, ErrCSR
		}
		for remaining := sequence.Bytes; len(remaining) != 0; {
			var name asn1.RawValue
			remaining, err = asn1.Unmarshal(remaining, &name)
			value := string(name.Bytes)
			if err != nil || name.Class != 2 || name.Tag != 2 ||
				name.IsCompound || !asciiName(value) ||
				!ValidName(strings.ToLower(value)) ||
				requireCanonical && value != strings.ToLower(value) {
				return nil, false, ErrCSR
			}
			names = append(names, value)
		}
	}
	return names, found, nil
}

// LeafMatchesNames checks every signed SAN GeneralName, not only the fields
// projected by Go's X.509 parser. It requires DNS SANs even for a CN-only CSR.
func LeafMatchesNames(leaf *x509.Certificate, expected []string) bool {
	if leaf == nil || leaf.IsCA || len(expected) == 0 ||
		len(leaf.DNSNames) != len(expected) ||
		len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 ||
		len(leaf.URIs) != 0 {
		return false
	}
	raw, found, err := parseRawDNSNames(leaf.Extensions, false)
	if err != nil || !found || !slices.Equal(raw, leaf.DNSNames) {
		return false
	}
	want := make(map[string]bool, len(expected))
	for _, name := range expected {
		if !ValidName(name) || want[name] {
			return false
		}
		want[name] = true
	}
	for _, name := range raw {
		canonical := strings.ToLower(name)
		if !want[canonical] {
			return false
		}
		delete(want, canonical)
	}
	if len(want) != 0 {
		return false
	}
	commonName := leaf.Subject.CommonName
	if commonName != "" && (!asciiName(commonName) ||
		!slices.Contains(expected, strings.ToLower(commonName))) {
		return false
	}
	commonNameCount := 0
	for _, attribute := range leaf.Subject.Names {
		if attribute.Type.Equal(commonNameOID) {
			commonNameCount++
		}
	}
	if commonNameCount > 1 || (commonNameCount == 1) != (commonName != "") {
		return false
	}
	for _, name := range expected {
		checkName := name
		if strings.HasPrefix(name, "*.") {
			checkName = "check." + strings.TrimPrefix(name, "*.")
		}
		if leaf.VerifyHostname(checkName) != nil {
			return false
		}
	}
	return true
}

// ValidName accepts canonical lower-case DNS identifiers, including one
// wildcard prefix, and excludes literals that X.509 interprets as IPs.
func ValidName(value string) bool {
	if strings.HasPrefix(value, "*.") {
		value = strings.TrimPrefix(value, "*.")
	}
	if len(value) < 3 || len(value) > 253 ||
		strings.ToLower(value) != value || !strings.Contains(value, ".") ||
		net.ParseIP(value) != nil {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' ||
			label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if character != '-' && (character < 'a' || character > 'z') &&
				(character < '0' || character > '9') {
				return false
			}
		}
	}
	return true
}

// CanonicalResponseName validates a DNS name received from an ACME server or
// certificate and folds ASCII letter case for identity comparison only. The
// original signed or serialized value must be retained by its caller.
func CanonicalResponseName(value string) (string, bool) {
	if len(value) < 3 || len(value) > 255 {
		return "", false
	}
	bytes := []byte(value)
	for index, character := range bytes {
		if character >= 'A' && character <= 'Z' {
			bytes[index] = character + ('a' - 'A')
		}
	}
	canonical := string(bytes)
	return canonical, ValidName(canonical)
}

// EqualResponseName compares validated DNS identities without changing their
// signed or serialized representations.
func EqualResponseName(left, right string) bool {
	canonicalLeft, validLeft := CanonicalResponseName(left)
	canonicalRight, validRight := CanonicalResponseName(right)
	return validLeft && validRight && canonicalLeft == canonicalRight
}

func asciiName(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] > 0x7f {
			return false
		}
	}
	return true
}
