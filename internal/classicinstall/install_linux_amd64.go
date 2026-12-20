// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package classicinstall keeps an ACME certificate and its local PKCS#8 key
// in one generation. Readers follow the synchronized current pointer.
package classicinstall

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

const (
	maxKeyBytes     = 64 << 10
	maxChainBytes   = 1 << 20
	maxPointerBytes = 128 << 10
	maxGenerations  = 1024
)

var ErrInstall = errors.New("ACME installation is unavailable or inconsistent")
var ErrNotCurrent = errors.New("ACME order is not eligible to replace the active generation")

type Store struct {
	root *os.File
	lock *os.File
}

type ownership struct {
	Version      int    `json:"version"`
	DirectoryURL string `json:"directoryURL"`
	AccountURL   string `json:"accountURL"`
}

type manifest struct {
	Version      int    `json:"version"`
	OperationID  string `json:"operationID"`
	DirectoryURL string `json:"directoryURL"`
	AccountURL   string `json:"accountURL"`
	OrderURL     string `json:"orderURL"`
	CSRHash      string `json:"csrHash"`
	KeyHash      string `json:"keyHash"`
	CertHash     string `json:"certHash"`
}

type pointer struct {
	Version      int      `json:"version"`
	DirectoryURL string   `json:"directoryURL"`
	AccountURL   string   `json:"accountURL"`
	Generations  []string `json:"generations"`
}

func Open(root string) (*Store, error) {
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, ErrInstall
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || resolved != root {
		return nil, ErrInstall
	}
	before, err := os.Lstat(root)
	if err != nil || !before.IsDir() || !owned(before) || before.Mode().Perm()&0077 != 0 {
		return nil, ErrInstall
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	directory := os.NewFile(uintptr(fd), "ACME installation directory")
	after, err := directory.Stat()
	if err != nil || !os.SameFile(before, after) || !owned(after) || after.Mode().Perm()&0077 != 0 {
		_ = directory.Close()
		return nil, ErrInstall
	}
	lockFD, err := syscall.Openat(fd, ".classic-install.lock",
		syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		_ = directory.Close()
		return nil, err
	}
	lock := os.NewFile(uintptr(lockFD), "ACME installation lock")
	lockInfo, err := lock.Stat()
	if err != nil || !secureRegular(lockInfo) ||
		syscall.Flock(lockFD, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		_ = lock.Close()
		_ = directory.Close()
		return nil, ErrInstall
	}
	return &Store{root: directory, lock: lock}, nil
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var err error
	if s.lock != nil {
		err = s.lock.Close()
		s.lock = nil
	}
	if s.root != nil {
		err = errors.Join(err, s.root.Close())
		s.root = nil
	}
	return err
}

// ValidateKey accepts exactly one unencrypted PKCS#8 private key and binds
// its public key to the signed CSR. The returned digest names the exact PEM.
func ValidateKey(encoded []byte, csr *x509.CertificateRequest) (string, error) {
	if csr == nil || csr.CheckSignature() != nil || len(encoded) == 0 ||
		len(encoded) > maxKeyBytes ||
		!bytes.HasPrefix(encoded, []byte("-----BEGIN PRIVATE KEY-----")) {
		return "", ErrInstall
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 ||
		len(bytes.TrimSpace(rest)) != 0 {
		return "", ErrInstall
	}
	publicDER, err := publicKeyDER(block.Bytes)
	clear(block.Bytes)
	if err != nil || !bytes.Equal(publicDER, csr.RawSubjectPublicKeyInfo) {
		return "", ErrInstall
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// Prepare makes the local key durable before newOrder is sent.
func (s *Store) Prepare(operationID, directoryURL, accountURL string, key []byte,
	csr *x509.CertificateRequest,
) (string, error) {
	if s == nil || s.root == nil || !validID(operationID) ||
		directoryURL == "" || accountURL == "" {
		return "", ErrInstall
	}
	digest, err := ValidateKey(key, csr)
	if err != nil {
		return "", err
	}
	ownerBytes, err := json.Marshal(ownership{
		Version: 1, DirectoryURL: directoryURL, AccountURL: accountURL,
	})
	if err != nil || s.writeOrVerify("owner.json", ownerBytes,
		maxPointerBytes) != nil {
		return "", ErrInstall
	}
	if err := s.writeOrVerify(keyName(operationID), key, maxKeyBytes); err != nil {
		return "", err
	}
	return digest, nil
}

func (s *Store) VerifyPrepared(operationID, directoryURL, accountURL,
	wantDigest string,
	csr *x509.CertificateRequest,
) error {
	if s == nil || !validID(operationID) || !validDigest(wantDigest) {
		return ErrInstall
	}
	owner, err := s.readOwner()
	if err != nil || owner.DirectoryURL != directoryURL ||
		owner.AccountURL != accountURL {
		return ErrInstall
	}
	key, err := s.read(keyName(operationID), maxKeyBytes)
	if err != nil {
		return err
	}
	defer clear(key)
	digest, err := ValidateKey(key, csr)
	if err != nil || digest != wantDigest {
		return ErrInstall
	}
	return nil
}

// Promote persists the verified chain and manifest before replacing current.
// The caller must first verify the chain against ACME, CSR and local policy.
func (s *Store) Promote(operationID, previousOperationID,
	directoryURL, accountURL, orderURL,
	wantKeyDigest string, csr *x509.CertificateRequest, chain []byte,
	retain int, protected map[string]bool,
) error {
	if s == nil || s.root == nil || !validID(operationID) ||
		directoryURL == "" || accountURL == "" || orderURL == "" ||
		retain < 2 || retain > 32 || len(chain) == 0 || len(chain) > maxChainBytes ||
		csr == nil || s.VerifyPrepared(operationID, directoryURL,
		accountURL, wantKeyDigest, csr) != nil {
		return ErrInstall
	}
	owner, err := s.readOwner()
	if err != nil || owner.DirectoryURL != directoryURL ||
		owner.AccountURL != accountURL {
		return ErrInstall
	}
	leafBlock, _ := pem.Decode(chain)
	if leafBlock == nil || leafBlock.Type != "CERTIFICATE" || len(leafBlock.Headers) != 0 {
		return ErrInstall
	}
	leaf, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil || !bytes.Equal(leaf.RawSubjectPublicKeyInfo,
		csr.RawSubjectPublicKeyInfo) {
		return ErrInstall
	}
	csrHash := sha256.Sum256(csr.Raw)
	certHash := sha256.Sum256(chain)
	record := manifest{
		Version: 1, OperationID: operationID, DirectoryURL: directoryURL,
		AccountURL: accountURL, OrderURL: orderURL,
		CSRHash: hex.EncodeToString(csrHash[:]), KeyHash: wantKeyDigest,
		CertHash: hex.EncodeToString(certHash[:]),
	}
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded) > maxPointerBytes {
		return ErrInstall
	}
	if err := s.writeOrVerify(certName(operationID), chain, maxChainBytes); err != nil {
		return err
	}
	if err := s.writeOrVerify(manifestName(operationID), encoded, maxPointerBytes); err != nil {
		return err
	}
	current, err := s.readPointer()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && (current.AccountURL != accountURL ||
		current.DirectoryURL != directoryURL) {
		return ErrInstall
	}
	if err == nil {
		if _, _, err := s.Current(); err != nil {
			return ErrInstall
		}
	}
	if len(current.Generations) > 0 && current.Generations[0] == operationID {
		return s.collectUnreferenced(current.Generations, protected,
			directoryURL, accountURL)
	}
	if len(current.Generations) > 0 &&
		(current.Generations[0] != previousOperationID ||
			slices.Contains(current.Generations, operationID)) {
		return ErrNotCurrent
	}
	all := append([]string{operationID}, current.Generations...)
	keep := make([]string, 0, len(all))
	for _, id := range all {
		if slices.Contains(keep, id) {
			return ErrInstall
		}
		if len(keep) < retain || protected[id] {
			keep = append(keep, id)
		}
	}
	if len(keep) > maxGenerations {
		return ErrInstall
	}
	next := pointer{
		Version: 1, DirectoryURL: directoryURL,
		AccountURL: accountURL, Generations: keep,
	}
	pointerBytes, err := json.Marshal(next)
	if err != nil || len(pointerBytes) > maxPointerBytes {
		return ErrInstall
	}
	if err := s.writeAtomic("current.json", pointerBytes); err != nil {
		return err
	}
	return s.collectUnreferenced(keep, protected, directoryURL, accountURL)
}

// Current validates the manifest, key and certificate selected by current.
// Consumers must call this before using the returned pair of paths.
func (s *Store) Current() (string, string, error) {
	current, err := s.readPointer()
	if err != nil || len(current.Generations) == 0 {
		return "", "", ErrInstall
	}
	owner, err := s.readOwner()
	if err != nil || owner.DirectoryURL != current.DirectoryURL ||
		owner.AccountURL != current.AccountURL {
		return "", "", ErrInstall
	}
	id := current.Generations[0]
	record, err := s.readManifest(id)
	if err != nil || record.AccountURL != current.AccountURL ||
		record.DirectoryURL != current.DirectoryURL {
		return "", "", ErrInstall
	}
	key, err := s.read(keyName(id), maxKeyBytes)
	if err != nil {
		return "", "", err
	}
	defer clear(key)
	chain, err := s.read(certName(id), maxChainBytes)
	if err != nil {
		return "", "", err
	}
	keyHash := sha256.Sum256(key)
	chainHash := sha256.Sum256(chain)
	if hex.EncodeToString(keyHash[:]) != record.KeyHash ||
		hex.EncodeToString(chainHash[:]) != record.CertHash {
		return "", "", ErrInstall
	}
	keyBlock, rest := pem.Decode(key)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" ||
		len(keyBlock.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return "", "", ErrInstall
	}
	publicDER, err := publicKeyDER(keyBlock.Bytes)
	clear(keyBlock.Bytes)
	if err != nil {
		return "", "", ErrInstall
	}
	certBlock, _ := pem.Decode(chain)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" ||
		len(certBlock.Headers) != 0 {
		return "", "", ErrInstall
	}
	leaf, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil || !bytes.Equal(publicDER, leaf.RawSubjectPublicKeyInfo) {
		return "", "", ErrInstall
	}
	return keyName(id), certName(id), nil
}

// ActiveOperationID returns the currently selected generation after checking
// the complete key/certificate pair. An absent pointer is a fresh store.
func (s *Store) ActiveOperationID() (string, error) {
	current, err := s.readPointer()
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil || len(current.Generations) == 0 {
		return "", ErrInstall
	}
	if _, _, err := s.Current(); err != nil {
		return "", err
	}
	return current.Generations[0], nil
}

func (s *Store) readOwner() (ownership, error) {
	data, err := s.read("owner.json", maxPointerBytes)
	if err != nil {
		return ownership{}, err
	}
	var owner ownership
	if json.Unmarshal(data, &owner) != nil || owner.Version != 1 ||
		owner.DirectoryURL == "" || owner.AccountURL == "" {
		return ownership{}, ErrInstall
	}
	canonical, err := json.Marshal(owner)
	if err != nil || !bytes.Equal(canonical, data) {
		return ownership{}, ErrInstall
	}
	return owner, nil
}

func publicKeyDER(privateDER []byte) ([]byte, error) {
	private, err := x509.ParsePKCS8PrivateKey(privateDER)
	if err != nil {
		return nil, ErrInstall
	}
	signer, ok := private.(crypto.Signer)
	if !ok {
		return nil, ErrInstall
	}
	return x509.MarshalPKIXPublicKey(signer.Public())
}

func (s *Store) readPointer() (pointer, error) {
	data, err := s.read("current.json", maxPointerBytes)
	if err != nil {
		return pointer{}, err
	}
	var current pointer
	if json.Unmarshal(data, &current) != nil || current.Version != 1 ||
		current.AccountURL == "" || current.DirectoryURL == "" ||
		len(current.Generations) == 0 || len(current.Generations) > maxGenerations {
		return pointer{}, ErrInstall
	}
	canonical, err := json.Marshal(current)
	if err != nil || !bytes.Equal(canonical, data) {
		return pointer{}, ErrInstall
	}
	seen := make(map[string]bool, len(current.Generations))
	for _, id := range current.Generations {
		if !validID(id) || seen[id] {
			return pointer{}, ErrInstall
		}
		seen[id] = true
	}
	return current, nil
}

func (s *Store) readManifest(id string) (manifest, error) {
	data, err := s.read(manifestName(id), maxPointerBytes)
	if err != nil {
		return manifest{}, err
	}
	var record manifest
	if json.Unmarshal(data, &record) != nil || record.Version != 1 ||
		record.OperationID != id || record.DirectoryURL == "" ||
		record.AccountURL == "" || record.OrderURL == "" ||
		!validDigest(record.CSRHash) || !validDigest(record.KeyHash) ||
		!validDigest(record.CertHash) {
		return manifest{}, ErrInstall
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(canonical, data) {
		return manifest{}, ErrInstall
	}
	return record, nil
}

func (s *Store) collectUnreferenced(keep []string, protected map[string]bool,
	directoryURL, accountURL string,
) (result error) {
	fd, err := syscall.Openat(int(s.root.Fd()), ".",
		syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	directory := os.NewFile(uintptr(fd), "ACME installation scan")
	defer func() { result = errors.Join(result, directory.Close()) }()
	entries, err := directory.ReadDir(maxGenerations*4 + 32)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(entries) >= maxGenerations*4+32 {
		return ErrInstall
	}
	for _, entry := range entries {
		name := entry.Name()
		if len(name) != len("manifest-")+22+len(".json") ||
			name[:len("manifest-")] != "manifest-" ||
			name[len(name)-len(".json"):] != ".json" {
			continue
		}
		id := name[len("manifest-") : len(name)-len(".json")]
		if !validID(id) || slices.Contains(keep, id) || protected[id] {
			continue
		}
		record, err := s.readManifest(id)
		if err != nil || record.DirectoryURL != directoryURL ||
			record.AccountURL != accountURL {
			return ErrInstall
		}
		for _, file := range []string{manifestName(id), certName(id), keyName(id)} {
			if err := syscall.Unlinkat(int(s.root.Fd()), file); err != nil {
				return err
			}
		}
	}
	return s.root.Sync()
}

func (s *Store) read(name string, maximum int) (data []byte, result error) {
	if s == nil || s.root == nil || maximum <= 0 {
		return nil, ErrInstall
	}
	fd, err := syscall.Openat(int(s.root.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { result = errors.Join(result, file.Close()) }()
	info, err := file.Stat()
	if err != nil || !secureRegular(info) || info.Size() <= 0 ||
		info.Size() > int64(maximum) {
		return nil, ErrInstall
	}
	data, err = io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil || len(data) == 0 || len(data) > maximum {
		clear(data)
		return nil, ErrInstall
	}
	return data, nil
}

func (s *Store) writeOrVerify(name string, data []byte, maximum int) error {
	if len(data) == 0 || len(data) > maximum {
		return ErrInstall
	}
	if err := s.writeExclusive(name, data); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	current, err := s.read(name, maximum)
	if err != nil || !bytes.Equal(current, data) {
		return ErrInstall
	}
	return nil
}

func (s *Store) writeExclusive(name string, data []byte) (result error) {
	fd, err := syscall.Openat(int(s.root.Fd()), name,
		syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	completed := false
	defer func() {
		result = errors.Join(result, file.Close())
		if !completed {
			result = errors.Join(result, syscall.Unlinkat(int(s.root.Fd()), name))
		}
	}()
	for len(data) > 0 {
		n, writeErr := file.Write(data)
		if writeErr != nil || n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := s.root.Sync(); err != nil {
		return err
	}
	completed = true
	return nil
}

func (s *Store) writeAtomic(name string, data []byte) (result error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temporary := ".tmp-" + hex.EncodeToString(nonce[:])
	if err := s.writeExclusive(temporary, data); err != nil {
		return err
	}
	defer func() {
		if err := syscall.Unlinkat(int(s.root.Fd()), temporary); err != nil &&
			!errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}()
	if err := syscall.Renameat(int(s.root.Fd()), temporary,
		int(s.root.Fd()), name); err != nil {
		return err
	}
	return s.root.Sync()
}

func validID(id string) bool {
	if len(id) != 22 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(id)
	return err == nil && len(decoded) == 16 &&
		base64.RawURLEncoding.EncodeToString(decoded) == id
}

func validDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}

func keyName(id string) string      { return "key-" + id + ".pem" }
func certName(id string) string     { return "cert-" + id + ".pem" }
func manifestName(id string) string { return "manifest-" + id + ".json" }

func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Getuid())
}

func secureRegular(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 &&
		stat.Uid == uint32(os.Getuid()) && stat.Nlink == 1
}
