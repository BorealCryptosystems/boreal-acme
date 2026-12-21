// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"os"
	"syscall"
	"testing"
	"time"
)

func TestRenewalScheduleBinding(t *testing.T) {
	s := testStore(t)
	subject, err := s.PutArtifact("subject", []byte("subject"))
	if err != nil {
		t.Fatal(err)
	}
	primary, err := s.PutArtifact("standalone", []byte("primary"))
	if err != nil {
		t.Fatal(err)
	}
	active := testReceipt(subject, primary, 1)
	if err := s.SaveActive(active); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0).UTC()
	r := RenewalSchedule{
		FormatVersion: FormatVersion, Source: "ari", CheckedAt: now,
		NextCheck: now.Add(time.Minute), RenewAt: now.Add(time.Hour), NotAfter: now.Add(2 * time.Hour),
		PrimaryArtifact: primary, PolicyDigest: active.PolicyDigest,
	}
	if err := s.SaveRenewalSchedule(active, r); err != nil {
		t.Fatal(err)
	}
	if got, found, err := s.LoadRenewalSchedule(active); err != nil || !found || got != r {
		t.Fatal("schedule did not round-trip")
	}
	other := active
	other.PrimaryArtifact, err = s.PutArtifact("standalone", []byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := s.LoadRenewalSchedule(other); err != nil || found {
		t.Fatal("schedule reused after replacement")
	}
	for _, delay := range []time.Duration{0, time.Minute - time.Nanosecond, 24*time.Hour + time.Second} {
		bad := r
		bad.NextCheck = now.Add(delay)
		if s.SaveRenewalSchedule(active, bad) == nil {
			t.Fatal("invalid poll interval accepted")
		}
	}
	if err := s.RebindPolicy(active, testDigest(5)); err != nil {
		t.Fatal(err)
	}
	if s.RebindPolicy(active, testDigest(6)) == nil || s.SaveRenewalSchedule(active, r) == nil {
		t.Fatal("stale receipt accepted")
	}
	if err := s.writeAtomic("renewal-schedule.json", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LoadRenewalSchedule(active); err == nil {
		t.Fatal("malformed schedule accepted")
	}
	path := s.path("renewal-schedule.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LoadRenewalSchedule(active); err == nil {
		t.Fatal("FIFO accepted as schedule")
	}
}
