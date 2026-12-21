// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package state owns the CLI's protected MTC credential artifacts, order
// receipts and account subdirectory. It serializes CLI runs with a lock.
package state

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/boreal-acme/internal/statekind"
)

const (
	FormatVersion = 2
	maxArtifact   = 1 << 20
	maxReceipt    = 96 << 10
)

var ErrState = errors.New("MTC CLI state unavailable or inconsistent")
var ErrRollback = errors.New("MTC CLI issuance rollback")

var artifactName = regexp.MustCompile(`^(subject|csr|standalone|relative)-[0-9a-f]{64}$`)

type Stage string

const (
	Standalone Stage = "standalone"
	Relative   Stage = "relative"
)

// Receipt describes only a completed server installation. Pending ACME work
// uses PendingOrder, so an unacknowledged candidate cannot become active.
type Receipt struct {
	FormatVersion    int      `json:"formatVersion"`
	Stage            Stage    `json:"stage"`
	LogNumber        uint16   `json:"logNumber"`
	Index            uint64   `json:"index"`
	Serial           string   `json:"serial"`
	TBSDigest        string   `json:"tbsDigest"`
	PolicyDigest     string   `json:"policyDigest"`
	LandmarkID       string   `json:"landmarkID,omitempty"`
	DirectoryURL     string   `json:"directoryURL"`
	AllowedOrigins   []string `json:"allowedOrigins,omitempty"`
	AccountURL       string   `json:"accountURL"`
	OrderURL         string   `json:"orderURL"`
	CertificateURL   string   `json:"certificateURL"`
	AlternateURLs    []string `json:"alternateURLs,omitempty"`
	SubjectArtifact  string   `json:"subjectArtifact"`
	PrimaryArtifact  string   `json:"primaryArtifact"`
	RelativeArtifact string   `json:"relativeArtifact,omitempty"`
	ServerGeneration string   `json:"serverGeneration"`
	UpdatedAt        string   `json:"updatedAt"`
}

type PendingOrder struct {
	FormatVersion           int      `json:"formatVersion"`
	Operation               string   `json:"operation"`
	DirectoryURL            string   `json:"directoryURL"`
	AllowedOrigins          []string `json:"allowedOrigins,omitempty"`
	AccountURL              string   `json:"accountURL"`
	OrderURL                string   `json:"orderURL"`
	SubjectArtifact         string   `json:"subjectArtifact"`
	CSRArtifact             string   `json:"csrArtifact"`
	PreviousSerial          string   `json:"previousSerial,omitempty"`
	PreviousSubjectArtifact string   `json:"previousSubjectArtifact,omitempty"`
	PreviousPrimaryArtifact string   `json:"previousPrimaryArtifact,omitempty"`
	Replaces                string   `json:"replaces,omitempty"`
	CreatedAt               string   `json:"createdAt"`
}

type Store struct {
	root *os.File
	lock *os.File
	mu   sync.Mutex
}

func Open(root string) (*Store, error) {
	if !filepath.IsAbs(root) || !secureDirectory(root) {
		return nil, ErrState
	}
	directory, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	if err := statekind.Claim(directory, statekind.MTC,
		".generic-acme.lock", "generic-account-key.pem", "generic-account.json"); err != nil {
		_ = directory.Close()
		return nil, ErrState
	}
	lockPath := filepath.Join(root, ".lock")
	fd, err := syscall.Openat(int(directory.Fd()), ".lock",
		syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		_ = directory.Close()
		return nil, err
	}
	lock := os.NewFile(uintptr(fd), lockPath)
	info, err := lock.Stat()
	if err != nil || !secureRegular(info) ||
		syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		_ = lock.Close()
		_ = directory.Close()
		return nil, ErrState
	}
	return &Store{root: directory, lock: lock}, nil
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var result error
	if s.lock != nil {
		result = s.lock.Close()
		s.lock = nil
	}
	if s.root != nil {
		result = errors.Join(result, s.root.Close())
		s.root = nil
	}
	return result
}

func (s *Store) path(name string) string {
	return filepath.Join(s.root.Name(), name)
}

func (s *Store) PutArtifact(kind string, data []byte) (string, error) {
	if (kind != "subject" && kind != "csr" &&
		kind != "standalone" && kind != "relative") ||
		len(data) == 0 || len(data) > maxArtifact {
		return "", ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root == nil {
		return "", ErrState
	}
	digest := sha256.Sum256(data)
	name := kind + "-" + hex.EncodeToString(digest[:])
	if existing, err := s.readUnlocked(name, maxArtifact); err == nil {
		if !bytes.Equal(existing, data) {
			return "", ErrState
		}
		return name, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := s.writeExclusive(name, data); err != nil {
		return "", err
	}
	return name, nil
}

func (s *Store) ReadArtifact(name string) ([]byte, error) {
	if !artifactName.MatchString(name) {
		return nil, ErrState
	}
	data, err := s.read(name, maxArtifact)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(data)
	if !strings.HasSuffix(name, hex.EncodeToString(digest[:])) {
		clear(data)
		return nil, ErrState
	}
	return data, nil
}

func (s *Store) SavePending(pending PendingOrder) error {
	if !validPending(pending) {
		return ErrState
	}
	encoded, err := json.Marshal(pending)
	if err != nil || len(encoded) > maxReceipt {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, name := range []string{pending.SubjectArtifact, pending.CSRArtifact,
		pending.PreviousSubjectArtifact, pending.PreviousPrimaryArtifact} {
		if name == "" {
			continue
		}
		artifact, err := s.verifiedArtifact(name)
		if err != nil {
			return err
		}
		clear(artifact)
	}
	prior, err := s.readUnlocked("pending.json", maxReceipt)
	if err == nil {
		if !bytes.Equal(prior, encoded) {
			return ErrRollback
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.writeAtomic("pending.json", encoded)
}

func (s *Store) LoadPending() (PendingOrder, bool, error) {
	data, err := s.read("pending.json", maxReceipt)
	if errors.Is(err, os.ErrNotExist) {
		return PendingOrder{}, false, nil
	}
	if err != nil {
		return PendingOrder{}, false, err
	}
	var pending PendingOrder
	if decodeStateRecord(data, &pending) != nil || !validPending(pending) {
		return PendingOrder{}, false, ErrState
	}
	for _, name := range []string{pending.SubjectArtifact, pending.CSRArtifact,
		pending.PreviousSubjectArtifact, pending.PreviousPrimaryArtifact} {
		if name == "" {
			continue
		}
		artifact, err := s.ReadArtifact(name)
		if err != nil {
			return PendingOrder{}, false, err
		}
		clear(artifact)
	}
	return pending, true, nil
}

func (s *Store) ClearPending(expectedOrder string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.readUnlocked(challengeActivationFile, maxReceipt); err == nil ||
		!errors.Is(err, os.ErrNotExist) {
		return ErrState
	}
	data, err := s.readUnlocked("pending.json", maxReceipt)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var pending PendingOrder
	if err != nil || decodeStateRecord(data, &pending) != nil ||
		!validPending(pending) || pending.OrderURL != expectedOrder {
		return ErrState
	}
	if err := os.Remove(s.path("pending.json")); err != nil {
		return err
	}
	return s.root.Sync()
}

func (s *Store) SaveActive(next Receipt) error {
	if !validReceipt(next) {
		return ErrState
	}
	encoded, err := json.Marshal(next)
	if err != nil || len(encoded) > maxReceipt {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, name := range []string{next.SubjectArtifact,
		next.PrimaryArtifact, next.RelativeArtifact} {
		if name != "" {
			artifact, err := s.verifiedArtifact(name)
			if err != nil {
				return err
			}
			clear(artifact)
		}
	}
	priorBytes, err := s.readUnlocked("active.json", maxReceipt)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		var prior Receipt
		if decodeStateRecord(priorBytes, &prior) != nil ||
			!validReceipt(prior) {
			return ErrState
		}
		if bytes.Equal(priorBytes, encoded) {
			return nil
		}
		if next.LogNumber != prior.LogNumber ||
			next.Index < prior.Index ||
			next.Index == prior.Index &&
				(prior.Stage != Standalone || next.Stage != Relative ||
					prior.Serial != next.Serial ||
					prior.TBSDigest != next.TBSDigest ||
					prior.PolicyDigest != next.PolicyDigest ||
					prior.SubjectArtifact != next.SubjectArtifact ||
					prior.PrimaryArtifact != next.PrimaryArtifact) {
			return ErrRollback
		}
	}
	return s.writeAtomic("active.json", encoded)
}

func (s *Store) LoadActive() (Receipt, bool, error) {
	data, err := s.read("active.json", maxReceipt)
	if errors.Is(err, os.ErrNotExist) {
		return Receipt{}, false, nil
	}
	if err != nil {
		return Receipt{}, false, err
	}
	var record Receipt
	if decodeStateRecord(data, &record) != nil || !validReceipt(record) {
		return Receipt{}, false, ErrState
	}
	for _, name := range []string{record.SubjectArtifact,
		record.PrimaryArtifact, record.RelativeArtifact} {
		if name != "" {
			artifact, err := s.ReadArtifact(name)
			if err != nil {
				return Receipt{}, false, err
			}
			clear(artifact)
		}
	}
	return record, true, nil
}

func validPending(p PendingOrder) bool {
	if p.FormatVersion != FormatVersion || p.DirectoryURL == "" ||
		p.AccountURL == "" || p.OrderURL == "" ||
		!strings.HasPrefix(p.SubjectArtifact, "subject-") ||
		!artifactName.MatchString(p.SubjectArtifact) ||
		!strings.HasPrefix(p.CSRArtifact, "csr-") ||
		!artifactName.MatchString(p.CSRArtifact) ||
		p.CreatedAt == "" || !validTime(p.CreatedAt) ||
		!validStateOrigins(p.AllowedOrigins) ||
		!validKnownOrderURL(p.DirectoryURL, p.OrderURL, p.AllowedOrigins...) {
		return false
	}
	if p.Replaces != "" {
		if _, _, err := acme.ParseARIIdentifier(p.Replaces); err != nil {
			return false
		}
	}
	switch p.Operation {
	case "issue":
		return p.Replaces == "" && p.PreviousSerial == "" &&
			p.PreviousSubjectArtifact == "" &&
			p.PreviousPrimaryArtifact == ""
	case "renew", "rekey":
		if p.PreviousSerial == "" ||
			!strings.HasPrefix(p.PreviousSubjectArtifact, "subject-") ||
			!artifactName.MatchString(p.PreviousSubjectArtifact) ||
			!strings.HasPrefix(p.PreviousPrimaryArtifact, "standalone-") ||
			!artifactName.MatchString(p.PreviousPrimaryArtifact) {
			return false
		}
		return p.Operation == "renew" &&
			p.SubjectArtifact == p.PreviousSubjectArtifact ||
			p.Operation == "rekey" &&
				p.SubjectArtifact != p.PreviousSubjectArtifact
	default:
		return false
	}
}

func validReceipt(r Receipt) bool {
	if r.FormatVersion != FormatVersion || r.LogNumber == 0 ||
		r.Index >= 1<<48 || r.Serial == "" ||
		!validDigest(r.TBSDigest) || !validDigest(r.PolicyDigest) ||
		!validDigest(r.ServerGeneration) ||
		!strings.HasPrefix(r.SubjectArtifact, "subject-") ||
		!artifactName.MatchString(r.SubjectArtifact) ||
		!strings.HasPrefix(r.PrimaryArtifact, "standalone-") ||
		!artifactName.MatchString(r.PrimaryArtifact) ||
		r.DirectoryURL == "" || r.AccountURL == "" ||
		r.OrderURL == "" || r.CertificateURL == "" ||
		!validTime(r.UpdatedAt) || !validAlternateURLs(r.AlternateURLs) ||
		!validStateOrigins(r.AllowedOrigins) ||
		!validKnownOrderURL(r.DirectoryURL, r.OrderURL, r.AllowedOrigins...) ||
		!validKnownOrderURL(r.DirectoryURL, r.CertificateURL, r.AllowedOrigins...) {
		return false
	}
	for _, alternate := range r.AlternateURLs {
		if !validKnownOrderURL(r.DirectoryURL, alternate, r.AllowedOrigins...) {
			return false
		}
	}
	serial, err := strconv.ParseUint(r.Serial, 10, 64)
	if err != nil || uint16(serial>>48) != r.LogNumber ||
		serial&(1<<48-1) != r.Index {
		return false
	}
	if r.Stage == Standalone {
		return r.RelativeArtifact == "" && r.LandmarkID == ""
	}
	return r.Stage == Relative && len(r.AlternateURLs) != 0 && r.LandmarkID != "" &&
		strings.HasPrefix(r.RelativeArtifact, "relative-") &&
		artifactName.MatchString(r.RelativeArtifact)
}

func validAlternateURLs(values []string) bool {
	if len(values) > 16 {
		return false
	}
	seen := make(map[string]bool, len(values))
	for _, value := range values {
		if value == "" || len(value) > 2048 || seen[value] {
			return false
		}
		seen[value] = true
	}
	return true
}

func (s *Store) verifiedArtifact(name string) ([]byte, error) {
	if !artifactName.MatchString(name) {
		return nil, ErrState
	}
	data, err := s.readUnlocked(name, maxArtifact)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(data)
	if !strings.HasSuffix(name, hex.EncodeToString(digest[:])) {
		clear(data)
		return nil, ErrState
	}
	return data, nil
}

func validDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}

func validTime(value string) bool {
	parsed, err := time.Parse(time.RFC3339, value)
	return err == nil && parsed.UTC().Format(time.RFC3339) == value
}

func secureDirectory(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode().Perm()&0077 == 0 &&
		owned(info)
}

func secureRegular(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 &&
		owned(info)
}

func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Getuid())
}

func (s *Store) read(name string, maximum int) ([]byte, error) {
	if s == nil {
		return nil, ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readUnlocked(name, maximum)
}

func (s *Store) readUnlocked(name string, maximum int) ([]byte, error) {
	if s.root == nil || name == "" || filepath.Base(name) != name {
		return nil, ErrState
	}
	fd, err := syscall.Open(s.path(name),
		syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !secureRegular(info) || info.Size() <= 0 ||
		info.Size() > int64(maximum) {
		return nil, ErrState
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil || len(data) == 0 || len(data) > maximum {
		clear(data)
		return nil, ErrState
	}
	return data, nil
}

func (s *Store) writeExclusive(name string, data []byte) error {
	if s.root == nil || name == "" || filepath.Base(name) != name {
		return ErrState
	}
	fd, err := syscall.Open(s.path(name),
		syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW,
		0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	completed := false
	defer func() {
		_ = file.Close()
		if !completed {
			_ = os.Remove(s.path(name))
		}
	}()
	for len(data) != 0 {
		count, err := file.Write(data)
		if err != nil || count <= 0 {
			return io.ErrShortWrite
		}
		data = data[count:]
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

func (s *Store) writeAtomic(name string, data []byte) error {
	if s.root == nil || name == "" || filepath.Base(name) != name {
		return ErrState
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temporary := ".tmp-" + hex.EncodeToString(nonce[:])
	if err := s.writeExclusive(temporary, data); err != nil {
		return err
	}
	defer os.Remove(s.path(temporary))
	if err := os.Rename(s.path(temporary), s.path(name)); err != nil {
		return err
	}
	return s.root.Sync()
}
