// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for ACME predecessor and local trust verification.

package main

import (
	"crypto/ed25519"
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

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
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
	spki := csr.RawSubjectPublicKeyInfo
	const index = 0
	limits := d.policy.Limits
	entry, tbs, err := certificate.BuildEntry(&x509.Certificate{
		NotBefore: d.now.Add(-30 * time.Minute), NotAfter: until,
		DNSNames: []string{"example.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature,
	}, spki, d.policy.CAID, 1, index, limits)
	requireSuccess(t, err)
	origin, err := certificate.LogOrigin(d.policy.CAID, 1)
	requireSuccess(t, err)
	proof := merkle.Proof{Subtree: merkle.Interval{Start: index, End: index + 1}}
	for i, id := range [][]byte{d.policy.CAID, d.policy.MirrorID} {
		name, err := certificate.Name(id)
		requireSuccess(t, err)
		signer, err := cosign.NewSigner(name, []*mldsa.PrivateKey{d.ca, d.mirror}[i])
		requireSuccess(t, err)
		sig, err := signer.Sign(origin, 0, index, index+1, merkle.LeafHash(entry))
		requireSuccess(t, err)
		proof.Signatures = append(proof.Signatures, merkle.Cosignature{ID: id, Signature: sig.Bytes})
	}
	der, err := certificate.Assemble(tbs, proof, limits)
	requireSuccess(t, err)
	bundle, err := transport.CertificatePropertiesPEM(d.policy.CAID, nil)
	requireSuccess(t, err)
	for _, cert := range [][]byte{der, d.issuer.Raw} {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})...)
	}
	return ca.MTCBundle{PEM: bundle, AnchorID: d.policy.CAID}
}
