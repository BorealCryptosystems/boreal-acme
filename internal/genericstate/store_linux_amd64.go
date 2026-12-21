// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package genericstate owns RFC 8555 account and operation state. Permanent
// profile markers separate conventional ACME, generic MTC and local MTC
// subscriber account directories.
package genericstate

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/BorealCryptosystems/boreal-acme/internal/statekind"
)

const (
	maxKeyBytes    = 64 << 10
	maxRecordBytes = 16 << 10
)

var ErrState = errors.New("generic ACME account state is unavailable or inconsistent")

type Phase string

const (
	Prepared              Phase = "prepared"
	CreationUncertain     Phase = "creation-uncertain"
	Active                Phase = "active"
	UpdateUncertain       Phase = "update-uncertain"
	DeactivationUncertain Phase = "deactivation-uncertain"
	Deactivated           Phase = "deactivated"
	Revoked               Phase = "revoked"
	RotationUncertain     Phase = "rotation-uncertain"
	RotationRetryable     Phase = "rotation-retryable"
	RotationRejected      Phase = "rotation-rejected"
	RotationCleanup       Phase = "rotation-cleanup"
)

type Record struct {
	FormatVersion   int      `json:"formatVersion"`
	DirectoryURL    string   `json:"directoryURL"`
	KeyDigest       string   `json:"keyDigest"`
	AccountURL      string   `json:"accountURL,omitempty"`
	Phase           Phase    `json:"phase"`
	Contacts        []string `json:"contacts,omitempty"`
	ActiveKeySlot   string   `json:"activeKeySlot,omitempty"`
	CandidateDigest string   `json:"candidateKeyDigest,omitempty"`
}

type Store struct {
	orders sync.Mutex
	root   *os.File
	lock   *os.File
	kind   statekind.Kind
}

func Open(root string) (*Store, error) {
	return open(root, statekind.GenericACME)
}

// OpenMTCAccount uses the same RFC account state machine with a distinct,
// permanent profile marker. Its key is never read from the generic profile.
func OpenMTCAccount(root string) (*Store, error) {
	return open(root, statekind.MTCAccount)
}

// OpenMTCClient owns RFC account, order and challenge state for a client
// without the local MTC web server. Its marker cannot be opened as ACME or
// as the web server's MTC account.
func OpenMTCClient(root string) (*Store, error) {
	return open(root, statekind.MTCClient)
}

func open(root string, kind statekind.Kind) (*Store, error) {
	if !filepath.IsAbs(root) {
		return nil, ErrState
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || resolved != root {
		return nil, ErrState
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || !owned(info) {
		return nil, ErrState
	}
	directory, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	openedInfo, err := directory.Stat()
	if err != nil || !os.SameFile(info, openedInfo) ||
		!openedInfo.IsDir() || openedInfo.Mode().Perm()&0077 != 0 || !owned(openedInfo) {
		_ = directory.Close()
		return nil, ErrState
	}
	if err := statekind.Claim(directory, kind,
		".lock", "account-key", "pending.json", "active.json", "intent.json"); err != nil {
		_ = directory.Close()
		return nil, ErrState
	}
	lockFD, err := syscall.Openat(int(directory.Fd()), ".generic-acme.lock",
		syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		_ = directory.Close()
		return nil, err
	}
	lock := os.NewFile(uintptr(lockFD), ".generic-acme.lock")
	lockInfo, err := lock.Stat()
	if err != nil || !secureRegular(lockInfo) ||
		syscall.Flock(lockFD, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		_ = lock.Close()
		_ = directory.Close()
		return nil, ErrState
	}
	return &Store{root: directory, lock: lock, kind: kind}, nil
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

func DigestKey(key []byte) string {
	digest := sha256.Sum256(key)
	return hex.EncodeToString(digest[:])
}

func (s *Store) CreateKey(key []byte) error {
	if len(key) == 0 || len(key) > maxKeyBytes {
		return ErrState
	}
	return s.writeExclusive("generic-account-key.pem", key)
}

func (s *Store) ReadKey() ([]byte, error) {
	return s.read("generic-account-key.pem", maxKeyBytes)
}

func (s *Store) ReadRecord() (Record, error) {
	data, err := s.read("generic-account.json", maxRecordBytes)
	if err != nil {
		return Record{}, err
	}
	defer clear(data)
	if err := checkRecordFields(data); err != nil {
		return Record{}, err
	}
	var record Record
	if json.Unmarshal(data, &record) != nil || !validRecord(record) {
		return Record{}, ErrState
	}
	if record.FormatVersion == 2 && s.kind != statekind.GenericACME &&
		s.kind != statekind.MTCClient {
		return Record{}, ErrState
	}
	return record, nil
}

func (s *Store) SaveRecord(record Record) error {
	if !validRecord(record) || record.FormatVersion == 2 &&
		s.kind != statekind.GenericACME && s.kind != statekind.MTCClient {
		return ErrState
	}
	data, err := json.Marshal(record)
	if err != nil || len(data) > maxRecordBytes {
		return ErrState
	}
	return s.writeAtomic("generic-account.json", data)
}

func validRecord(record Record) bool {
	if (record.FormatVersion != 1 && record.FormatVersion != 2) ||
		!validExactStateURL(record.DirectoryURL, false) ||
		len(record.KeyDigest) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(record.KeyDigest)
	if err != nil || hex.EncodeToString(decoded) != record.KeyDigest {
		return false
	}
	if record.FormatVersion == 1 {
		if record.ActiveKeySlot != "" || record.CandidateDigest != "" {
			return false
		}
	} else if record.ActiveKeySlot != "primary" && record.ActiveKeySlot != "secondary" {
		return false
	}
	if record.CandidateDigest != "" &&
		(!validKeyDigest(record.CandidateDigest) || record.CandidateDigest == record.KeyDigest) {
		return false
	}
	switch record.Phase {
	case Prepared, CreationUncertain:
		return record.AccountURL == "" && len(record.Contacts) == 0 &&
			record.CandidateDigest == ""
	case UpdateUncertain:
		return validAccountURL(record.AccountURL) && record.CandidateDigest == ""
	case Active, DeactivationUncertain, Deactivated, Revoked:
		return validAccountURL(record.AccountURL) && len(record.Contacts) == 0 &&
			record.CandidateDigest == ""
	case RotationUncertain, RotationRetryable, RotationRejected, RotationCleanup:
		return record.FormatVersion == 2 && validAccountURL(record.AccountURL) &&
			len(record.Contacts) == 0 && record.CandidateDigest != ""
	default:
		return false
	}
}

func validKeyDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}

func validAccountURL(value string) bool {
	return validExactStateURL(value, true)
}

func validExactStateURL(value string, requirePath bool) bool {
	if value == "" || len(value) > 2048 || strings.ContainsAny(value, "#\\") ||
		hasEncodedAccountAuthority(value) ||
		strings.IndexFunc(value, func(r rune) bool { return r <= ' ' || r >= 0x7f }) >= 0 {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.Hostname() == "" || requirePath && parsed.Path == "" ||
		parsed.User != nil ||
		parsed.Opaque != "" || parsed.Fragment != "" || parsed.RawFragment != "" ||
		parsed.String() != value || strings.HasSuffix(parsed.Host, ":") ||
		strings.IndexFunc(parsed.Host, unsafeDecodedAccountHostRune) >= 0 ||
		strings.IndexFunc(parsed.Path, func(r rune) bool { return r < ' ' || r == 0x7f }) >= 0 {
		return false
	}
	if parsed.Port() != "" {
		port, err := strconv.Atoi(parsed.Port())
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	query, err := url.QueryUnescape(parsed.RawQuery)
	if err != nil || strings.IndexFunc(query, func(r rune) bool { return r < ' ' || r == 0x7f }) >= 0 {
		return false
	}
	return true
}

func unsafeDecodedAccountHostRune(value rune) bool {
	return value == '%' || value == '/' || value <= ' ' || value >= 0x7f
}

func hasEncodedAccountAuthority(value string) bool {
	authority := strings.TrimPrefix(value, "https://")
	if end := strings.IndexAny(authority, "/?"); end >= 0 {
		authority = authority[:end]
	}
	return strings.Contains(authority, "%")
}

func checkRecordFields(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return ErrState
	}
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return ErrState
		}
		seen[name] = true
		switch name {
		case "formatVersion", "directoryURL", "keyDigest", "accountURL", "phase", "contacts",
			"activeKeySlot", "candidateKeyDigest":
		default:
			return ErrState
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return ErrState
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF {
		return ErrState
	}
	return nil
}

func (s *Store) read(name string, maximum int) ([]byte, error) {
	if s == nil || s.root == nil {
		return nil, ErrState
	}
	fd, err := syscall.Openat(int(s.root.Fd()), name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !secureRegular(info) || info.Size() <= 0 || info.Size() > int64(maximum) {
		return nil, ErrState
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil || len(data) == 0 || len(data) > maximum {
		clear(data)
		return nil, ErrState
	}
	return data, nil
}

func (s *Store) writeExclusive(name string, data []byte) (result error) {
	if s == nil || s.root == nil || name == "" || filepath.Base(name) != name {
		return ErrState
	}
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
		if err := syscall.Unlinkat(int(s.root.Fd()), temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}()
	if err := syscall.Renameat(int(s.root.Fd()), temporary, int(s.root.Fd()), name); err != nil {
		return err
	}
	return s.root.Sync()
}

func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Getuid())
}

func secureRegular(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 &&
		owned(info) && info.Sys().(*syscall.Stat_t).Nlink == 1
}
