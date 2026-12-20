// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"errors"
	"testing"
	"time"
)

func TestRelativeRetryAfterSurvivesRestartAndCannotMoveEarlier(t *testing.T) {
	store := testStore(t)
	subject, err := store.PutArtifact("subject", []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	primary, err := store.PutArtifact("standalone", []byte("certificate"))
	if err != nil {
		t.Fatal(err)
	}
	active := testReceipt(subject, primary, 7)
	active.AlternateURLs = []string{"https://ca.example/relative/1"}
	if err := store.SaveActive(active); err != nil {
		t.Fatal(err)
	}
	wait := RelativeWait{
		FormatVersion:    FormatVersion,
		OrderURL:         active.OrderURL,
		ServerGeneration: active.ServerGeneration,
		NotBefore:        time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339),
		RequiresOperator: true,
	}
	if err := store.SaveRelativeWait(wait); err != nil {
		t.Fatal(err)
	}
	old := wait
	old.NotBefore = time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	if err := store.SaveRelativeWait(old); !errors.Is(err, ErrRollback) {
		t.Fatalf("Retry-After was shortened: %v", err)
	}
	root := store.root.Name()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	delay, pending, err := store.LoadRelativeWait(active)
	if err != nil || !pending || delay < 119*time.Minute {
		t.Fatalf("restarted watcher polled early: %v %v %v", delay, pending, err)
	}
	stored, exists, err := store.ReadRelativeWait()
	if err != nil || !exists || !stored.RequiresOperator || stored.NotBefore != wait.NotBefore {
		t.Fatalf("relative operator wait lost across restart: %#v, %v", stored, err)
	}
	other := active
	other.OrderURL = "https://ca.example/order/other"
	if _, pending, err := store.LoadRelativeWait(other); err != nil || pending {
		t.Fatalf("wait state leaked to another order: %v %v", pending, err)
	}
}
