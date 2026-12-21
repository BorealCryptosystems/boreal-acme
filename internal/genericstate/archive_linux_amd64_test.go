// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package genericstate

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func pendingRecord(n int) OrderState {
	id := binary.BigEndian.AppendUint64(make([]byte, 8), uint64(n))
	return OrderState{
		FormatVersion: 1, OperationID: base64.RawURLEncoding.EncodeToString(id),
		Identity: OrderIdentity{
			AccountURL: "https://ca.example/account/1", Operation: "issue",
			CSRDER: []byte{1}, Identifiers: []string{"example.test"},
		},
		CreationUncertain: &OrderCreation{},
	}
}

func fullOrderStore(t *testing.T) (*Store, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxGenericStoredOrders {
		writeOrderFixture(t, root, pendingRecord(i))
	}
	return s, root
}

func writeOrderFixture(t *testing.T, root string, record OrderState) {
	t.Helper()
	data, err := marshalOrderState(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, orderStateFile(record.OperationID)), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestOrderCapacityAndArchivedPredecessor(t *testing.T) {
	s, root := fullOrderStore(t)
	old := pendingRecord(0)
	next := pendingRecord(maxGenericStoredOrders)
	next.Identity.Operation = "renew"
	next.Identity.PreviousOperationID = old.OperationID
	next.Identity.PreviousCertDigest = strings.Repeat("a", 64)
	next.Identity.PreviousVerifiedAt = time.Unix(1800000000, 0).UTC().Format(time.RFC3339Nano)
	if s.PrepareOrderSlot() == nil || s.CreateOrderState(next) == nil {
		t.Fatal("uncertain work displaced")
	}
	if _, err := s.ReadOrderState(next.OperationID); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("excess order persisted")
	}
	complete := old
	complete.CreationUncertain = nil
	complete.Valid = &OrderResource{
		URL: "https://ca.example/order/1", FinalizeURL: "https://ca.example/finalize/1",
		CertificateURL: "https://ca.example/cert/1",
	}
	if err := s.ReplaceOrderState(old, complete); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateOrderState(next); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ids, err := s.ListOrderOperationIDs()
	if err != nil || len(ids) != maxGenericStoredOrders || slices.Contains(ids, old.OperationID) || !slices.Contains(ids, next.OperationID) {
		t.Fatalf("active enumeration: %d, %v", len(ids), err)
	}
	stored, err := s.ReadOrderState(next.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	prior, err := s.ReadOrderState(stored.Identity.PreviousOperationID)
	if err != nil || !sameOrderState(prior, complete) {
		t.Fatal("lost archived ARI predecessor", err)
	}
	if s.CreateOrderState(old) == nil || s.ReplaceOrderState(complete, old) == nil {
		t.Fatal("archived operation mutable")
	}
	if err := s.ReplaceOrderState(next, next); err != nil {
		t.Fatal("active order cannot progress", err)
	}
}

func TestLegacyOverflowAndArchiveConfinement(t *testing.T) {
	s, root := fullOrderStore(t)
	defer s.Close()
	rejected := pendingRecord(maxGenericStoredOrders)
	rejected.CreationUncertain = nil
	rejected.CreationRejected = &OrderCreation{}
	writeOrderFixture(t, root, rejected)
	dir := filepath.Join(root, orderArchive)
	if err := os.Symlink(t.TempDir(), dir); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ListOrderOperationIDs(); err == nil {
		t.Fatal("archive symlink followed")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	writeOrderFixture(t, dir, rejected)
	if _, err := s.ListOrderOperationIDs(); err == nil {
		t.Fatal("archive conflict overwritten")
	}
	if err := os.Remove(filepath.Join(dir, orderStateFile(rejected.OperationID))); err != nil {
		t.Fatal(err)
	}
	ids, err := s.ListOrderOperationIDs()
	if err != nil || len(ids) != maxGenericStoredOrders || slices.Contains(ids, rejected.OperationID) {
		t.Fatalf("legacy overflow not recovered: %d, %v", len(ids), err)
	}
	if got, err := s.ReadOrderState(rejected.OperationID); err != nil || got.CreationRejected == nil {
		t.Fatal("missing rejection", err)
	}
}
