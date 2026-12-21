// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package genericstate

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
)

const maxGenericOrderStateBytes = 2 << 20
const maxGenericStoredOrders = 1024
const maxGenericStateDirectoryEntries = maxGenericStoredOrders + maxStoredChallenges + 64
const MaxFinalizeAttempts = 3

type OrderIdentity struct {
	Operation           string   `json:"operation"`
	AccountURL          string   `json:"accountURL"`
	CSRDER              []byte   `json:"csrDER"`
	Identifiers         []string `json:"identifiers"`
	CertProfile         string   `json:"certProfile,omitempty"`
	Replaces            string   `json:"replaces,omitempty"`
	PreviousOperationID string   `json:"previousOperationID,omitempty"`
	PreviousCertDigest  string   `json:"previousCertDigest,omitempty"`
	PreviousVerifiedAt  string   `json:"previousVerifiedAt,omitempty"`
	InstallDirectory    string   `json:"installDirectory,omitempty"`
	SubjectKeyDigest    string   `json:"subjectKeyDigest,omitempty"`
}

type OrderCreation struct {
	KnownURL string `json:"knownURL,omitempty"`
}

type OrderResource struct {
	URL            string `json:"url"`
	FinalizeURL    string `json:"finalizeURL"`
	CertificateURL string `json:"certificateURL,omitempty"`
}

// FinalizeResource records each reserved POST to the exact finalize URL.
// Zero is accepted only to read an older uncertain record; its retry budget
// is exhausted because the number of prior POSTs cannot be established.
type FinalizeResource struct {
	OrderResource
	Attempts uint8 `json:"attempts,omitempty"`
}

// Exactly one variant is set. CreationUncertain is persisted before newOrder.
// FinalizeUncertain is persisted before finalize and blocks automatic repeats.
type OrderState struct {
	FormatVersion     int               `json:"formatVersion"`
	OperationID       string            `json:"operationID"`
	Identity          OrderIdentity     `json:"identity"`
	CreationUncertain *OrderCreation    `json:"creationUncertain,omitempty"`
	CreationRejected  *OrderCreation    `json:"creationRejected,omitempty"`
	KnownPending      *OrderResource    `json:"knownPending,omitempty"`
	Ready             *OrderResource    `json:"ready,omitempty"`
	FinalizeUncertain *FinalizeResource `json:"finalizeUncertain,omitempty"`
	Processing        *OrderResource    `json:"processing,omitempty"`
	Valid             *OrderResource    `json:"valid,omitempty"`
	Invalid           *OrderResource    `json:"invalid,omitempty"`
}

func NewOrderOperationID() (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(random[:]), nil
}

// PrepareOrderSlot checks capacity before staging private key material.
// CreateOrderState repeats the check under the lock that protects insertion.
func (s *Store) PrepareOrderSlot() error {
	if s == nil {
		return ErrState
	}
	s.orders.Lock()
	defer s.orders.Unlock()
	_, err := s.orderIDs(1)
	return err
}

func (s *Store) CreateOrderState(state OrderState) error {
	data, err := marshalOrderState(state)
	if err != nil {
		return err
	}
	if s == nil || s.root == nil {
		return ErrState
	}
	s.orders.Lock()
	defer s.orders.Unlock()
	if _, err := s.ReadOrderState(state.OperationID); !errors.Is(err, os.ErrNotExist) {
		return ErrState
	}
	if _, err := s.orderIDs(1); err != nil {
		return err
	}
	return s.writeExclusive(orderStateFile(state.OperationID), data)
}

func (s *Store) ReadOrderState(operationID string) (OrderState, error) {
	if !validOrderOperationID(operationID) {
		return OrderState{}, ErrState
	}
	state, err := s.readOrder(operationID)
	if !errors.Is(err, os.ErrNotExist) {
		return state, err
	}
	return s.readArchivedOrder(operationID)
}

func (s *Store) readOrder(operationID string) (OrderState, error) {
	data, err := s.read(orderStateFile(operationID), maxGenericOrderStateBytes)
	if err != nil {
		return OrderState{}, err
	}
	var state OrderState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&state) != nil || decoder.Decode(new(any)) != io.EOF ||
		state.OperationID != operationID {
		return OrderState{}, ErrState
	}
	canonical, err := marshalOrderState(state)
	if err != nil || !bytes.Equal(canonical, data) {
		return OrderState{}, ErrState
	}
	return state, nil
}

func (s *Store) ReplaceOrderState(expected, next OrderState) error {
	if expected.OperationID != next.OperationID ||
		!sameOrderIdentity(expected.Identity, next.Identity) {
		return ErrState
	}
	if s == nil || !validOrderOperationID(expected.OperationID) {
		return ErrState
	}
	s.orders.Lock()
	defer s.orders.Unlock()
	current, err := s.readOrder(expected.OperationID)
	if err != nil || !sameOrderState(current, expected) {
		return ErrState
	}
	data, err := marshalOrderState(next)
	if err != nil {
		return err
	}
	return s.writeAtomic(orderStateFile(next.OperationID), data)
}

func (s *Store) ListOrderOperationIDs() ([]string, error) {
	if s == nil {
		return nil, ErrState
	}
	s.orders.Lock()
	defer s.orders.Unlock()
	return s.orderIDs(0)
}

func (s *Store) orderIDs(reserve int) (ids []string, result error) {
	if s == nil || s.root == nil {
		return nil, ErrState
	}
	fd, err := syscall.Openat(int(s.root.Fd()), ".",
		syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	directory := os.NewFile(uintptr(fd), "generic ACME state directory")
	defer func() {
		result = errors.Join(result, directory.Close())
	}()
	entries, err := directory.ReadDir(maxGenericStateDirectoryEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > maxGenericStateDirectoryEntries {
		return nil, ErrState
	}
	ids = make([]string, 0)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "generic-order-") ||
			!strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, "generic-order-"), ".json")
		if !validOrderOperationID(id) {
			return nil, ErrState
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids)+reserve > maxGenericStoredOrders {
		return s.retireOrders(ids, len(entries), reserve)
	}
	if len(entries)+reserve > maxGenericStateDirectoryEntries {
		return nil, ErrState
	}
	if reserve == 0 {
		for _, id := range ids {
			if _, err := s.readOrder(id); err != nil {
				return nil, ErrState
			}
		}
	}
	return ids, nil
}

func orderStateFile(operationID string) string {
	return "generic-order-" + operationID + ".json"
}

func validOrderOperationID(operationID string) bool {
	if len(operationID) != 22 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(operationID)
	return err == nil && len(decoded) == 16 &&
		base64.RawURLEncoding.EncodeToString(decoded) == operationID
}

func marshalOrderState(state OrderState) ([]byte, error) {
	if !validOrderState(state) {
		return nil, ErrState
	}
	data, err := json.Marshal(state)
	if err != nil || len(data) > maxGenericOrderStateBytes {
		return nil, ErrState
	}
	return data, nil
}

func validOrderState(state OrderState) bool {
	if state.FormatVersion != 1 || !validOrderOperationID(state.OperationID) ||
		!validExactStateURL(state.Identity.AccountURL, true) ||
		len(state.Identity.CSRDER) == 0 || len(state.Identity.CSRDER) > 1<<20 ||
		len(state.Identity.Identifiers) == 0 ||
		len(state.Identity.Identifiers) > 100 || len(state.Identity.Replaces) > 2048 ||
		len(state.Identity.CertProfile) > 64 {
		return false
	}
	for _, character := range state.Identity.CertProfile {
		if character < 'a' || character > 'z' &&
			(character < '0' || character > '9') && character != '-' {
			return false
		}
	}
	if (state.Identity.InstallDirectory == "") !=
		(state.Identity.SubjectKeyDigest == "") {
		return false
	}
	if state.Identity.InstallDirectory != "" &&
		(!filepath.IsAbs(state.Identity.InstallDirectory) ||
			filepath.Clean(state.Identity.InstallDirectory) != state.Identity.InstallDirectory ||
			!validStoredCertDigest(state.Identity.SubjectKeyDigest)) {
		return false
	}
	switch state.Identity.Operation {
	case "issue":
		if state.Identity.PreviousOperationID != "" ||
			state.Identity.PreviousCertDigest != "" ||
			state.Identity.PreviousVerifiedAt != "" ||
			state.Identity.Replaces != "" {
			return false
		}
	case "renew", "rekey":
		if !validOrderOperationID(state.Identity.PreviousOperationID) ||
			state.Identity.PreviousOperationID == state.OperationID ||
			!validStoredCertDigest(state.Identity.PreviousCertDigest) {
			return false
		}
		verifiedAt, err := time.Parse(time.RFC3339Nano,
			state.Identity.PreviousVerifiedAt)
		if err != nil || verifiedAt.IsZero() ||
			verifiedAt.UTC().Format(time.RFC3339Nano) != state.Identity.PreviousVerifiedAt {
			return false
		}
		if state.Identity.Replaces != "" {
			if _, _, err := acme.ParseARIIdentifier(state.Identity.Replaces); err != nil {
				return false
			}
		}
	default:
		return false
	}
	seen := make(map[string]bool, len(state.Identity.Identifiers))
	for _, name := range state.Identity.Identifiers {
		if name == "" || len(name) > 255 || seen[name] {
			return false
		}
		seen[name] = true
	}
	variants := 0
	if state.CreationUncertain != nil {
		variants++
		if state.CreationUncertain.KnownURL != "" &&
			!validExactStateURL(state.CreationUncertain.KnownURL, true) {
			return false
		}
	}
	if state.CreationRejected != nil {
		variants++
		if state.CreationRejected.KnownURL != "" {
			return false
		}
	}
	for _, resource := range []*OrderResource{
		state.KnownPending, state.Ready,
		state.Processing, state.Valid, state.Invalid,
	} {
		if resource == nil {
			continue
		}
		variants++
		if !validExactStateURL(resource.URL, true) ||
			!validExactStateURL(resource.FinalizeURL, true) ||
			resource.CertificateURL != "" &&
				!validExactStateURL(resource.CertificateURL, true) {
			return false
		}
	}
	if state.FinalizeUncertain != nil {
		variants++
		resource := state.FinalizeUncertain
		if !validExactStateURL(resource.URL, true) ||
			!validExactStateURL(resource.FinalizeURL, true) ||
			resource.CertificateURL != "" &&
				!validExactStateURL(resource.CertificateURL, true) ||
			resource.Attempts > MaxFinalizeAttempts {
			return false
		}
	}
	return variants == 1 &&
		(state.Valid == nil || state.Valid.CertificateURL != "")
}

func sameOrderIdentity(left, right OrderIdentity) bool {
	if left.Operation != right.Operation ||
		left.AccountURL != right.AccountURL || left.Replaces != right.Replaces ||
		left.PreviousOperationID != right.PreviousOperationID ||
		left.PreviousCertDigest != right.PreviousCertDigest ||
		left.PreviousVerifiedAt != right.PreviousVerifiedAt ||
		left.InstallDirectory != right.InstallDirectory ||
		left.SubjectKeyDigest != right.SubjectKeyDigest ||
		!bytes.Equal(left.CSRDER, right.CSRDER) ||
		len(left.Identifiers) != len(right.Identifiers) {
		return false
	}
	for index := range left.Identifiers {
		if left.Identifiers[index] != right.Identifiers[index] {
			return false
		}
	}
	return true
}

func validStoredCertDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}

func sameOrderState(left, right OrderState) bool {
	leftJSON, leftErr := marshalOrderState(left)
	rightJSON, rightErr := marshalOrderState(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
}
