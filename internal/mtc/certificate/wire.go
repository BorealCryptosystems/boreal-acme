// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package certificate

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"math/big"

	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/merkle"
	"github.com/BorealCryptosystems/boreal-acme/internal/x509path"
)

type parsed struct {
	Certificate *x509.Certificate
	Proof       merkle.Proof
	Entry       []byte
	Index       uint64
	LogNumber   uint16
	TBS         []byte
}

func rawFields(der []byte) ([][]byte, error) {
	var sequence asn1.RawValue
	rest, err := asn1.Unmarshal(der, &sequence)
	if err != nil || len(rest) != 0 || sequence.Class != 0 ||
		sequence.Tag != asn1.TagSequence || !sequence.IsCompound {
		return nil, ErrCertificate
	}
	var fields [][]byte
	for body := sequence.Bytes; len(body) > 0; {
		if len(fields) == 10 {
			return nil, ErrCertificate
		}
		var field asn1.RawValue
		body, err = asn1.Unmarshal(body, &field)
		if err != nil {
			return nil, ErrCertificate
		}
		fields = append(fields, field.FullBytes)
	}
	return fields, nil
}

func rawValue(der []byte) (asn1.RawValue, error) {
	var value asn1.RawValue
	rest, err := asn1.Unmarshal(der, &value)
	if err != nil || len(rest) != 0 {
		return asn1.RawValue{}, ErrCertificate
	}
	return value, nil
}

func proofAlgorithm() []byte {
	encoded, _ := asn1.Marshal(struct{ OID asn1.ObjectIdentifier }{proofOID})
	return encoded
}

// EntryFromTBS reconstructs the signed log entry for an MTC -09 TBS.
// The caller bounds and validates the DER before using the result.
func EntryFromTBS(tbs []byte, extensions []merkle.Extension) ([]byte, error) {
	fields, err := rawFields(tbs)
	if err != nil || len(fields) < 7 || len(fields) > 10 ||
		!bytes.Equal(fields[2], proofAlgorithm()) {
		return nil, ErrCertificate
	}
	version, err := rawValue(fields[0])
	if err != nil || version.Class != 2 || version.Tag != 0 ||
		!bytes.Equal(version.Bytes, []byte{0x02, 0x01, 0x02}) {
		return nil, ErrCertificate
	}
	spki, err := rawFields(fields[6])
	if err != nil || len(spki) != 2 {
		return nil, ErrCertificate
	}
	hash := sha256.Sum256(fields[6])
	hashDER, err := asn1.Marshal(hash[:])
	if err != nil {
		return nil, err
	}
	data := make([]byte, 0, len(tbs))
	data = append(data, fields[0]...)
	data = append(data, fields[3]...)
	data = append(data, fields[4]...)
	data = append(data, fields[5]...)
	data = append(data, spki[0]...)
	data = append(data, hashDER...)
	lastTag := 0
	for _, optional := range fields[7:] {
		value, err := rawValue(optional)
		if err != nil || value.Class != 2 || value.Tag <= lastTag || value.Tag > 3 {
			return nil, ErrCertificate
		}
		lastTag = value.Tag
		data = append(data, optional...)
	}
	return merkle.MarshalLogEntry(merkle.LogEntry{
		Extensions: extensions, Type: 1, Data: data,
	})
}

func parse(der []byte, limits Limits) (parsed, error) {
	if !limits.valid() || len(der) == 0 ||
		len(der) > limits.MaxCertificateBytes {
		return parsed{}, ErrLimit
	}
	if err := x509path.ValidateDER(der, x509path.DERLimits{
		MaxBytes:    limits.MaxCertificateBytes,
		MaxDepth:    limits.MaxASN1Depth,
		MaxElements: limits.MaxASN1Elements,
	}); err != nil {
		return parsed{}, err
	}
	outer, err := rawFields(der)
	if err != nil || len(outer) != 3 ||
		!bytes.Equal(outer[1], proofAlgorithm()) {
		return parsed{}, ErrCertificate
	}
	fields, err := rawFields(outer[0])
	if err != nil || len(fields) < 7 || !bytes.Equal(fields[2], outer[1]) {
		return parsed{}, ErrCertificate
	}
	bitWire, err := rawValue(outer[2])
	if err != nil || bitWire.Class != 0 || bitWire.Tag != asn1.TagBitString ||
		len(bitWire.Bytes) == 0 || len(bitWire.Bytes)-1 > limits.MaxProofBytes {
		return parsed{}, ErrLimit
	}
	var bits asn1.BitString
	rest, err := asn1.Unmarshal(outer[2], &bits)
	if err != nil || len(rest) != 0 || bits.BitLength%8 != 0 ||
		len(bits.Bytes) > limits.MaxProofBytes {
		return parsed{}, ErrCertificate
	}
	if err := preflightExtensions(bits.Bytes, limits); err != nil {
		return parsed{}, err
	}
	proof, err := merkle.ParseProof(bits.Bytes,
		limits.MaxProofBytes, limits.MaxCosignatures)
	if err != nil {
		return parsed{}, ErrCertificate
	}
	entry, err := EntryFromTBS(outer[0], proof.Extensions)
	if err != nil {
		return parsed{}, err
	}
	var serial *big.Int
	rest, err = asn1.Unmarshal(fields[1], &serial)
	if err != nil || len(rest) != 0 || serial == nil || serial.Sign() <= 0 ||
		serial.BitLen() > 64 {
		return parsed{}, ErrCertificate
	}
	value := serial.Uint64()
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return parsed{}, ErrCertificate
	}
	return parsed{
		Certificate: certificate, Proof: proof, Entry: entry,
		LogNumber: uint16(value >> 48), Index: value & (1<<48 - 1),
		TBS: outer[0],
	}, nil
}

func preflightExtensions(proof []byte, limits Limits) error {
	if len(proof) < 2 {
		return ErrCertificate
	}
	length := int(proof[0])<<8 | int(proof[1])
	if length > limits.MaxExtensionBytes || length > len(proof)-2 {
		return ErrLimit
	}
	count := 0
	for position := 2; position < 2+length; {
		if count >= limits.MaxExtensions || 2+length-position < 4 {
			return ErrLimit
		}
		itemLength := int(proof[position+2])<<8 | int(proof[position+3])
		position += 4 + itemLength
		if position > 2+length {
			return ErrCertificate
		}
		count++
	}
	return nil
}
