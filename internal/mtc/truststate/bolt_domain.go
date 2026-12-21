// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package truststate

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"

	"github.com/BorealCryptosystems/boreal-acme/internal/mtc/merkle"
	bolt "go.etcd.io/bbolt"
)

// This bucket name is part of the existing paired on-disk format.
var trustTable = []byte("bigfoot_mtc_trust_v1")

var trustIdentityKey = []byte("identity")

var trustRoleKey = []byte("role")

var trustPolicyKey = []byte("policy")

var trustCheckpointKey = []byte("checkpoint")

var trustCRLKey = []byte("crl")

// The v1 on-disk record limit includes the version and SHA-256 digest.
const maxStoredValue = 4 << 20

type boltDomain struct {
	db       *bolt.DB
	maxBytes int
}

func openDomain(db *bolt.DB, maxBytes int, existing bool) (boltDomain, error) {
	if !existing {
		err := db.Update(func(tx *bolt.Tx) error {
			_, err := tx.CreateBucket(trustTable)
			return err
		})
		if err != nil {
			return boltDomain{}, err
		}
	}
	return boltDomain{db: db, maxBytes: maxBytes}, nil
}

func (d boltDomain) Close() error {
	return d.db.Close()
}

func (d boltDomain) read(key []byte, limit int) ([]byte, bool, error) {
	if d.db == nil || len(key) == 0 || limit <= 0 || limit > maxStoredValue {
		return nil, false, ErrState
	}
	var result []byte
	err := d.db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(trustTable)
		if bucket == nil || bucket.Bucket(key) != nil {
			return ErrState
		}
		value := bucket.Get(key)
		if len(value) > limit || value != nil && len(value) == 0 {
			return ErrState
		}
		result = bytes.Clone(value)
		return nil
	})
	if err != nil {
		return nil, false, errors.Join(ErrState, err)
	}
	return result, result != nil, nil
}

// Require the exact prior record inside the write transaction. A commit
// error can only be reconciled by reading back the exact intended bytes.
func (d boltDomain) compareAndSwap(key, previous, next []byte, found bool, limit int) error {
	if d.db == nil || len(key) == 0 || len(next) == 0 || len(next) > limit ||
		limit > maxStoredValue || found != (len(previous) != 0) {
		return ErrState
	}
	err := d.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(trustTable)
		if bucket == nil || bucket.Bucket(key) != nil {
			return ErrState
		}
		current := bucket.Get(key)
		if (current != nil) != found || !bytes.Equal(current, previous) {
			return ErrState
		}
		return bucket.Put(key, next)
	})
	if err == nil || errors.Is(err, ErrState) {
		return err
	}
	stored, present, readErr := d.read(key, limit)
	if readErr == nil && present && bytes.Equal(stored, next) {
		return nil
	}
	return errors.Join(ErrState, err, readErr)
}

func bucketHasEntries(bucket *bolt.Bucket) bool {
	first, _ := bucket.Cursor().First()
	return first != nil
}

func (d boltDomain) initialize(identity, role string, existing bool) error {
	if len(identity) == 0 || len(identity) > 255 ||
		(role != "configuration" && role != "anchor") {
		return ErrState
	}
	stored, found, err := d.read(trustIdentityKey, 255)
	if err != nil || found != existing {
		return ErrState
	}
	storedRole, roleFound, err := d.read(trustRoleKey, 16)
	if err != nil || roleFound != found {
		return ErrState
	}
	if existing {
		if !bytes.Equal(stored, []byte(identity)) ||
			!bytes.Equal(storedRole, []byte(role)) {
			return ErrState
		}
		return nil
	}
	for _, key := range [][]byte{trustPolicyKey, trustCheckpointKey,
		trustCRLKey} {
		_, present, err := d.read(key, d.maxBytes+40)
		if err != nil || present {
			return ErrState
		}
	}
	writeErr := d.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(trustTable)
		if bucket == nil || bucketHasEntries(bucket) {
			return ErrState
		}
		if err := bucket.Put(trustIdentityKey, []byte(identity)); err != nil {
			return err
		}
		return bucket.Put(trustRoleKey, []byte(role))
	})
	actualIdentity, identityFound, identityErr := d.read(trustIdentityKey, 255)
	actualRole, actualRoleFound, roleErr := d.read(trustRoleKey, 16)
	if identityErr == nil && roleErr == nil && identityFound &&
		actualRoleFound && bytes.Equal(actualIdentity, []byte(identity)) &&
		bytes.Equal(actualRole, []byte(role)) {
		return nil
	}
	return errors.Join(ErrState, writeErr, identityErr, roleErr)
}

func encodeRecord(value Snapshot, payload bool) ([]byte, error) {
	if value.Version == 0 ||
		payload && (len(value.Payload) == 0 ||
			sha256.Sum256(value.Payload) != value.Digest) {
		return nil, ErrState
	}
	length := 40
	if payload {
		length += len(value.Payload)
	}
	wire := make([]byte, length)
	binary.BigEndian.PutUint64(wire[:8], value.Version)
	copy(wire[8:40], value.Digest[:])
	if payload {
		copy(wire[40:], value.Payload)
	}
	return wire, nil
}

func (d boltDomain) readRecord(maxBytes int, payload bool) (
	Snapshot, bool, error,
) {
	if maxBytes <= 0 {
		return Snapshot{}, false, ErrState
	}
	if maxBytes > d.maxBytes {
		maxBytes = d.maxBytes
	}
	wire, found, err := d.read(trustPolicyKey, maxBytes+40)
	if err != nil || !found {
		return Snapshot{}, found, err
	}
	if len(wire) < 40 || !payload && len(wire) != 40 ||
		payload && len(wire) == 40 {
		return Snapshot{}, false, ErrState
	}
	result := Snapshot{Version: binary.BigEndian.Uint64(wire[:8])}
	copy(result.Digest[:], wire[8:40])
	if result.Version == 0 {
		return Snapshot{}, false, ErrState
	}
	if payload {
		result.Payload = bytes.Clone(wire[40:])
		if sha256.Sum256(result.Payload) != result.Digest {
			return Snapshot{}, false, ErrState
		}
	}
	return result, true, nil
}

func (d boltDomain) writeRecord(previous Snapshot, found bool,
	next Snapshot, payload bool,
) error {
	if len(next.Payload) > d.maxBytes {
		return ErrLimit
	}
	nextWire, err := encodeRecord(next, payload)
	if err != nil {
		return err
	}
	var priorWire []byte
	if found {
		priorWire, err = encodeRecord(previous, payload)
		if err != nil {
			return err
		}
	}
	return d.compareAndSwap(trustPolicyKey, priorWire, nextWire,
		found, d.maxBytes+40)
}

func encodeCheckpoint(value Checkpoint) ([]byte, error) {
	if value.Size == 0 || value.Size > merkle.MaxTreeSize {
		return nil, ErrState
	}
	wire := make([]byte, 40)
	binary.BigEndian.PutUint64(wire[:8], value.Size)
	copy(wire[8:], value.Root[:])
	return wire, nil
}

func (d boltDomain) readCheckpoint() (Checkpoint, bool, error) {
	wire, found, err := d.read(trustCheckpointKey, 40)
	if err != nil || !found {
		return Checkpoint{}, found, err
	}
	if len(wire) != 40 {
		return Checkpoint{}, false, ErrState
	}
	value := Checkpoint{Size: binary.BigEndian.Uint64(wire[:8])}
	copy(value.Root[:], wire[8:])
	if value.Size == 0 || value.Size > merkle.MaxTreeSize {
		return Checkpoint{}, false, ErrState
	}
	return value, true, nil
}

func (d boltDomain) writeCheckpoint(previous Checkpoint, found bool,
	next Checkpoint,
) error {
	nextWire, err := encodeCheckpoint(next)
	if err != nil {
		return err
	}
	var priorWire []byte
	if found {
		priorWire, err = encodeCheckpoint(previous)
		if err != nil {
			return err
		}
	}
	return d.compareAndSwap(trustCheckpointKey, priorWire, nextWire,
		found, 40)
}

func encodeCRL(value CRLHighWater) ([]byte, error) {
	if value.PolicyVersion == 0 || value.Number < 0 {
		return nil, ErrState
	}
	wire := make([]byte, 80)
	binary.BigEndian.PutUint64(wire[:8], value.PolicyVersion)
	copy(wire[8:40], value.PolicyDigest[:])
	binary.BigEndian.PutUint64(wire[40:48], uint64(value.Number))
	copy(wire[48:80], value.DERHash[:])
	return wire, nil
}

func (d boltDomain) readCRL() (CRLHighWater, bool, error) {
	wire, found, err := d.read(trustCRLKey, 80)
	if err != nil || !found {
		return CRLHighWater{}, found, err
	}
	if len(wire) != 80 || binary.BigEndian.Uint64(wire[40:48]) > math.MaxInt64 {
		return CRLHighWater{}, false, ErrState
	}
	value := CRLHighWater{
		PolicyVersion: binary.BigEndian.Uint64(wire[:8]),
		Number:        int64(binary.BigEndian.Uint64(wire[40:48])),
	}
	copy(value.PolicyDigest[:], wire[8:40])
	copy(value.DERHash[:], wire[48:80])
	if value.PolicyVersion == 0 {
		return CRLHighWater{}, false, ErrState
	}
	return value, true, nil
}

func (d boltDomain) writeCRL(previous CRLHighWater, found bool,
	next CRLHighWater,
) error {
	nextWire, err := encodeCRL(next)
	if err != nil {
		return err
	}
	var priorWire []byte
	if found {
		priorWire, err = encodeCRL(previous)
		if err != nil {
			return err
		}
	}
	return d.compareAndSwap(trustCRLKey, priorWire, nextWire, found, 80)
}
