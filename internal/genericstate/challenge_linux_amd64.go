// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package genericstate

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
)

const maxChallengeStateBytes = 16 << 10
const maxStoredChallenges = 1024

// MaxChallengeActivationAttempts bounds explicit retries of an uncertain JWS.
const MaxChallengeActivationAttempts = 3

// ChallengeIdentity binds the public proof to one account and authorization.
// The optional order ID identifies a locally managed order; a preauthorization
// has no order ID.
type ChallengeIdentity struct {
	AccountURL       string `json:"accountURL"`
	AccountKeyDigest string `json:"accountKeyDigest"`
	OrderID          string `json:"orderID,omitempty"`
	AuthorizationURL string `json:"authorizationURL"`
	ChallengeURL     string `json:"challengeURL"`
	DNSName          string `json:"dnsName"`
	Wildcard         bool   `json:"wildcard,omitempty"`
	Type             string `json:"type"`
	Token            string `json:"token"`
	Proof            string `json:"proof"`
	Webroot          string `json:"webroot,omitempty"`
}

// ChallengePublication records the inode that this operation owns. The CLI
// never removes a replacement file or a file beneath a replacement webroot.
type ChallengePublication struct {
	RootDevice uint64 `json:"rootDevice,omitempty"`
	RootInode  uint64 `json:"rootInode,omitempty"`
	FileDevice uint64 `json:"fileDevice,omitempty"`
	FileInode  uint64 `json:"fileInode,omitempty"`
	Attempts   uint8  `json:"attempts,omitempty"`
}

// Exactly one variant is present. ActivationUncertain is persisted before the
// JWS request, including before a retry explicitly confirmed by the operator.
type ChallengeState struct {
	FormatVersion       int                   `json:"formatVersion"`
	ID                  string                `json:"id"`
	Identity            ChallengeIdentity     `json:"identity"`
	Prepared            *struct{}             `json:"prepared,omitempty"`
	Published           *ChallengePublication `json:"published,omitempty"`
	ActivationUncertain *ChallengePublication `json:"activationUncertain,omitempty"`
	CleanupNeeded       *ChallengePublication `json:"cleanupNeeded,omitempty"`
	Cleaned             *struct{}             `json:"cleaned,omitempty"`
}

func NewChallengeID() (string, error) {
	return NewOrderOperationID()
}

func (s *Store) CreateChallengeState(state ChallengeState) error {
	data, err := marshalChallengeState(state)
	if err != nil {
		return err
	}
	return s.writeExclusive(challengeStateFile(state.ID), data)
}

func (s *Store) ReadChallengeState(id string) (ChallengeState, error) {
	if !validOrderOperationID(id) {
		return ChallengeState{}, ErrState
	}
	data, err := s.read(challengeStateFile(id), maxChallengeStateBytes)
	if err != nil {
		return ChallengeState{}, err
	}
	var state ChallengeState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&state) != nil || decoder.Decode(new(any)) != io.EOF ||
		state.ID != id {
		return ChallengeState{}, ErrState
	}
	canonical, err := marshalChallengeState(state)
	if err != nil || !bytes.Equal(canonical, data) {
		return ChallengeState{}, ErrState
	}
	return state, nil
}

func (s *Store) ReplaceChallengeState(expected, next ChallengeState) error {
	if expected.ID != next.ID || expected.Identity != next.Identity {
		return ErrState
	}
	current, err := s.ReadChallengeState(expected.ID)
	if err != nil {
		return err
	}
	oldData, err := marshalChallengeState(expected)
	if err != nil {
		return err
	}
	currentData, err := marshalChallengeState(current)
	if err != nil || !bytes.Equal(oldData, currentData) {
		return ErrState
	}
	data, err := marshalChallengeState(next)
	if err != nil {
		return err
	}
	return s.writeAtomic(challengeStateFile(next.ID), data)
}

func (s *Store) ListChallengeIDs() (ids []string, result error) {
	if s == nil || s.root == nil {
		return nil, ErrState
	}
	fd, err := syscall.Openat(int(s.root.Fd()), ".",
		syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	directory := os.NewFile(uintptr(fd), "generic ACME challenge states")
	defer func() {
		result = errors.Join(result, directory.Close())
	}()
	entries, err := directory.ReadDir(maxGenericStateDirectoryEntries + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(entries) > maxGenericStateDirectoryEntries {
		return nil, ErrState
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "generic-challenge-") ||
			!strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, "generic-challenge-"), ".json")
		if !validOrderOperationID(id) {
			return nil, ErrState
		}
		if _, err := s.ReadChallengeState(id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
		if len(ids) > maxStoredChallenges {
			return nil, ErrState
		}
	}
	sort.Strings(ids)
	return ids, nil
}

func challengeStateFile(id string) string {
	return "generic-challenge-" + id + ".json"
}

func marshalChallengeState(state ChallengeState) ([]byte, error) {
	if !validChallengeState(state) {
		return nil, ErrState
	}
	data, err := json.Marshal(state)
	if err != nil || len(data) > maxChallengeStateBytes {
		return nil, ErrState
	}
	return data, nil
}

func validChallengeState(state ChallengeState) bool {
	identity := state.Identity
	if state.FormatVersion != 1 || !validOrderOperationID(state.ID) ||
		!validExactStateURL(identity.AccountURL, true) ||
		!validKeyDigest(identity.AccountKeyDigest) ||
		!validExactStateURL(identity.AuthorizationURL, true) ||
		!validExactStateURL(identity.ChallengeURL, true) ||
		(identity.OrderID != "" && !validOrderOperationID(identity.OrderID)) ||
		!validChallengeDNSName(identity.DNSName) ||
		len(identity.Token) < 22 || len(identity.Token) > 256 ||
		len(identity.Proof) == 0 || len(identity.Proof) > 512 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(identity.Token)
	if err != nil || len(decoded) < 16 ||
		base64.RawURLEncoding.EncodeToString(decoded) != identity.Token {
		return false
	}
	switch identity.Type {
	case "http-01":
		if identity.Wildcard || !strings.HasPrefix(identity.Proof, identity.Token+".") ||
			!filepath.IsAbs(identity.Webroot) ||
			filepath.Clean(identity.Webroot) != identity.Webroot ||
			len(identity.Webroot) > 4096 {
			return false
		}
		thumbprint := strings.TrimPrefix(identity.Proof, identity.Token+".")
		decoded, err := base64.RawURLEncoding.DecodeString(thumbprint)
		if err != nil || len(decoded) != 32 ||
			base64.RawURLEncoding.EncodeToString(decoded) != thumbprint {
			return false
		}
	case "dns-01":
		if identity.Webroot != "" || len(identity.Proof) != 43 {
			return false
		}
		decoded, err := base64.RawURLEncoding.DecodeString(identity.Proof)
		if err != nil || len(decoded) != 32 ||
			base64.RawURLEncoding.EncodeToString(decoded) != identity.Proof {
			return false
		}
	default:
		return false
	}
	variants := 0
	if state.Prepared != nil {
		variants++
	}
	for _, publication := range []*ChallengePublication{
		state.Published, state.ActivationUncertain, state.CleanupNeeded,
	} {
		if publication == nil {
			continue
		}
		variants++
		if identity.Type == "http-01" && (publication.RootDevice == 0 ||
			publication.RootInode == 0 || publication.FileDevice == 0 ||
			publication.FileInode == 0) {
			return false
		}
		if identity.Type == "dns-01" && (publication.RootDevice != 0 ||
			publication.RootInode != 0 || publication.FileDevice != 0 ||
			publication.FileInode != 0) {
			return false
		}
	}
	if state.Published != nil && state.Published.Attempts != 0 ||
		state.ActivationUncertain != nil &&
			(state.ActivationUncertain.Attempts == 0 ||
				state.ActivationUncertain.Attempts > MaxChallengeActivationAttempts) ||
		state.CleanupNeeded != nil &&
			state.CleanupNeeded.Attempts > MaxChallengeActivationAttempts {
		return false
	}
	if state.Cleaned != nil {
		variants++
	}
	return variants == 1
}

func validChallengeDNSName(value string) bool {
	if len(value) < 3 || len(value) > 253 ||
		strings.ToLower(value) != value || !strings.Contains(value, ".") {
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
