// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for ACME predecessor and local trust verification.

package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	ca "github.com/BorealCryptosystems/boreal-acme/internal/acmeclient"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/certificate"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/cosign"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/merkle"
	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/transport"
)

func requireSuccess(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type distribution struct {
	policy     transport.PublicTrustPolicyV2
	ca, mirror *mldsa.PrivateKey
	issuer     *x509.Certificate
	now        time.Time
	path       string
}

// Serve real signed files over loopback HTTPS. Only the signed CRL is published.
func newDistribution(t *testing.T) *distribution {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /crl", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		http.ServeFile(w, r, filepath.Join(dir, "crl"))
	})
	origin := httptest.NewTLSServer(mux)
	t.Cleanup(origin.Close)
	ca, err := mldsa.GenerateKey(mldsa.MLDSA44())
	requireSuccess(t, err)
	mirror, err := mldsa.GenerateKey(mldsa.MLDSA44())
	requireSuccess(t, err)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	requireSuccess(t, err)
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(3 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, pub, key)
	requireSuccess(t, err)
	root, err = x509.ParseCertificate(rootDER)
	requireSuccess(t, err)
	id := []byte{0x81, 0xfd, 0x59, 1}
	subject, err := certificate.IssuerName(id)
	requireSuccess(t, err)
	capability, err := asn1.Marshal(struct {
		Algorithm  pkix.AlgorithmIdentifier
		Start, End *big.Int
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}},
		Start:     big.NewInt(1 << 48), End: big.NewInt(1<<48 + 1023),
	})
	requireSuccess(t, err)
	prefix, err := asn1.MarshalWithParams(origin.URL, "ia5")
	requireSuccess(t, err)
	urls, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: prefix})
	requireSuccess(t, err)
	issuerDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), RawSubject: subject, SubjectKeyId: id,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 38}, Critical: true, Value: capability},
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2}, Value: urls},
		},
	}, root, ca.Public(), key)
	requireSuccess(t, err)
	issuer, err := x509.ParseCertificate(issuerDER)
	requireSuccess(t, err)
	policy := transport.PublicTrustPolicyV2{
		FormatVersion: 2, PolicyVersion: 1, ExpiresAt: now.Add(time.Hour).Unix(),
		CAPrefixURL: origin.URL, MirrorPrefixURL: origin.URL + "/mirror", CRLURL: origin.URL + "/crl",
		Mode: certificate.TrustPKIX, LogNumber: 1, CAID: id, MirrorID: []byte{0x81, 0xfd, 0x59, 2},
		CAPublic: ca.Public().(*mldsa.PublicKey).Bytes(), MirrorPublic: mirror.Public().(*mldsa.PublicKey).Bytes(),
		Purpose: x509.ExtKeyUsageServerAuth, MaxCRLBytes: 1 << 20, MaxCRLEntries: 128,
		CACertificateDER: issuerDER, RootsDER: [][]byte{rootDER}, TransportRootsDER: [][]byte{origin.Certificate().Raw},
		MaxChainCertificates: 3, MaxChainBytes: 1 << 20, MaxNameWork: 1024, MaxPolicyWork: 1024,
		Limits: certificate.DefaultLimits(),
	}
	return &distribution{
		policy: policy, ca: ca, mirror: mirror, issuer: issuer, now: now, path: filepath.Join(dir, "crl"),
	}
}

func (d *distribution) publish(t *testing.T, number int64, until time.Time, revoked bool) {
	t.Helper()
	crl := &x509.RevocationList{
		Number: big.NewInt(number), ThisUpdate: d.now.Add(-time.Minute), NextUpdate: until,
	}
	if revoked {
		crl.RevokedCertificateEntries = []x509.RevocationListEntry{{
			SerialNumber: big.NewInt(1 << 48), RevocationTime: d.now.Add(-2 * time.Minute),
		}}
	}
	der, err := x509.CreateRevocationList(rand.Reader, crl, d.issuer, d.ca)
	requireSuccess(t, err)
	requireSuccess(t, os.WriteFile(d.path, der, 0600))
}

func (d *distribution) issue(t *testing.T, csr *x509.CertificateRequest, until time.Time) ca.MTCBundle {
	t.Helper()
	return d.issueWithCosigners(t, csr, until, 2)
}

func (d *distribution) issueWithCosigners(t *testing.T, csr *x509.CertificateRequest,
	until time.Time, count int,
) ca.MTCBundle {
	t.Helper()
	const index = 0
	algorithm := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}}
	tbs := d.fixtureTBS(t, csr.RawSubjectPublicKeyInfo, until, algorithm)
	entry, err := certificate.EntryFromTBS(tbs, nil)
	requireSuccess(t, err)
	origin, err := certificate.LogOrigin(d.policy.CAID, 1)
	requireSuccess(t, err)
	proof := merkle.Proof{Subtree: merkle.Interval{Start: index, End: index + 1}}
	ids := [][]byte{d.policy.CAID, d.policy.MirrorID}
	keys := []*mldsa.PrivateKey{d.ca, d.mirror}
	// Each extra test signer uses a distinct single-byte OID arc.
	if count < len(ids) || count > 127 {
		t.Fatal("invalid test signer count")
	}
	for len(ids) < count {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		requireSuccess(t, err)
		ids = append(ids, []byte{0x81, 0xfd, 0x59, byte(len(ids) + 1)})
		keys = append(keys, key)
	}
	for i, id := range ids {
		name, err := certificate.Name(id)
		requireSuccess(t, err)
		message, err := cosign.Message(name, origin, 0, index, index+1, merkle.LeafHash(entry))
		requireSuccess(t, err)
		key := keys[i]
		signature, err := key.Sign(rand.Reader, message, &mldsa.Options{})
		requireSuccess(t, err)
		requireSuccess(t, mldsa.Verify(key.PublicKey(), message, signature, &mldsa.Options{}))
		proof.Signatures = append(proof.Signatures, merkle.Cosignature{
			ID:        id,
			Signature: signature,
		})
	}
	wire, err := merkle.MarshalProof(proof)
	requireSuccess(t, err)
	der, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{
		TBS:       asn1.RawValue{FullBytes: tbs},
		Algorithm: algorithm,
		Signature: asn1.BitString{Bytes: wire, BitLength: 8 * len(wire)},
	})
	requireSuccess(t, err)
	bundle, err := transport.CertificatePropertiesPEM(d.policy.CAID, nil)
	requireSuccess(t, err)
	for _, cert := range [][]byte{der, d.issuer.Raw} {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})...)
	}
	return ca.MTCBundle{PEM: bundle, AnchorID: d.policy.CAID}
}

// fixtureTBS encodes only the single DNS leaf used by the signed CRL fixture.
// Its serial is log 1, entry 0. No issuance machinery is needed in the CLI.
func (d *distribution) fixtureTBS(t *testing.T, spki []byte, until time.Time,
	algorithm pkix.AlgorithmIdentifier,
) []byte {
	t.Helper()
	encode := func(value any) []byte {
		t.Helper()
		der, err := asn1.Marshal(value)
		requireSuccess(t, err)
		return der
	}
	usage := encode(asn1.BitString{Bytes: []byte{0x80}, BitLength: 1})
	serverAuth := encode([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}})
	names := encode([]asn1.RawValue{{
		Class: asn1.ClassContextSpecific,
		Tag:   2,
		Bytes: []byte("example.test"),
	}})
	type validity struct {
		NotBefore time.Time
		NotAfter  time.Time
	}
	return encode(struct {
		Version    int `asn1:"explicit,tag:0"`
		Serial     *big.Int
		Algorithm  pkix.AlgorithmIdentifier
		Issuer     asn1.RawValue
		Validity   validity
		Subject    pkix.RDNSequence
		SPKI       asn1.RawValue
		Extensions []pkix.Extension `asn1:"explicit,tag:3"`
	}{
		Version:   2,
		Serial:    big.NewInt(1 << 48),
		Algorithm: algorithm,
		Issuer:    asn1.RawValue{FullBytes: d.issuer.RawSubject},
		Validity:  validity{NotBefore: d.now.Add(-30 * time.Minute), NotAfter: until},
		SPKI:      asn1.RawValue{FullBytes: spki},
		Extensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: usage},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: serverAuth},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Critical: true, Value: names},
		},
	})
}
