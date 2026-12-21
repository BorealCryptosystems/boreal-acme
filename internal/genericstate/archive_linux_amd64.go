// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package genericstate

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

const orderArchive = "completed-orders"

func completedOrder(state OrderState) bool {
	return state.Valid != nil || state.Invalid != nil || state.CreationRejected != nil
}

func (s *Store) openArchive(create bool) (*os.File, error) {
	if s == nil || s.root == nil {
		return nil, ErrState
	}
	root := int(s.root.Fd())
	if create {
		if err := unix.Mkdirat(root, orderArchive, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, err
		}
		if err := s.root.Sync(); err != nil {
			return nil, err
		}
	}
	fd, err := unix.Openat(root, orderArchive, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), orderArchive)
	info, err := dir.Stat()
	if err != nil || !info.IsDir() || !owned(info) || info.Mode().Perm() != 0700 {
		_ = dir.Close()
		return nil, ErrState
	}
	return dir, nil
}

// Archived records are immutable and remain addressable by operation ID,
// including predecessors used for ARI and for in-flight renewals.
func (s *Store) readArchivedOrder(id string) (OrderState, error) {
	dir, err := s.openArchive(false)
	if err != nil {
		return OrderState{}, err
	}
	archived := Store{root: dir}
	state, err := archived.readOrder(id)
	if closeErr := dir.Close(); closeErr != nil {
		return OrderState{}, closeErr
	}
	if err != nil {
		return OrderState{}, err
	}
	if !completedOrder(state) {
		return OrderState{}, ErrState
	}
	return state, nil
}

// Called under the exclusive store lock. Prefer failed terminal operations,
// then completed issuances. Within each group the order is deterministic.
// Never move pending or uncertain work. The archive is never enumerated.
func (s *Store) retireOrders(ids []string, entries, reserve int) (remaining []string, result error) {
	var failed, valid []string
	for _, id := range ids {
		state, err := s.readOrder(id)
		if err != nil {
			return nil, ErrState
		}
		switch {
		case state.Invalid != nil || state.CreationRejected != nil:
			failed = append(failed, id)
		case state.Valid != nil:
			valid = append(valid, id)
		}
	}
	count := len(ids) + reserve - maxGenericStoredOrders
	candidates := append(failed, valid...)
	if count > len(candidates) || entries+reserve+1-count > maxGenericStateDirectoryEntries {
		return nil, ErrState
	}
	dir, err := s.openArchive(true)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, dir.Close()) }()
	retired := make(map[string]bool, count)
	for _, id := range candidates[:count] {
		name := orderStateFile(id)
		if err := unix.Renameat2(int(s.root.Fd()), name, int(dir.Fd()), name, unix.RENAME_NOREPLACE); err != nil {
			return nil, err
		}
		if err := dir.Sync(); err != nil {
			return nil, err
		}
		if err := s.root.Sync(); err != nil {
			return nil, err
		}
		retired[id] = true
	}
	for _, id := range ids {
		if !retired[id] {
			remaining = append(remaining, id)
		}
	}
	return remaining, nil
}
