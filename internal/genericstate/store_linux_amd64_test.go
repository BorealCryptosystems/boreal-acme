// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package genericstate

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestAccountURLRequiresExactBoundedHTTPS(t *testing.T) {
	for _, value := range []string{
		"https://ca.example/acme/account/%7Eone?cursor=2",
		"https://ca.example/account/%2Fone?cursor=%25",
		"https://ca.example/account/../other",
		"https://ca.example:443/acme/account/one",
	} {
		if !validAccountURL(value) {
			t.Fatalf("valid account URL rejected: %q", value)
		}
	}
	for _, value := range []string{
		"http://ca.example/account/one",
		"https://u@ca.example/account/one",
		"https://ca.example/account/one#",
		"https://ca.example/account/one\\sub",
		"https://ca.example:bad/account/one",
		"https://ca.example:/account/one",
		"https://%C3%A9.example/account/one",
		"https://ca%2Fother.example/account/one",
		"https://ca%20other.example/account/one",
		"https://ca%2Eexample/account/one",
		"https://[::1/account/one",
		"https://ca.example:65536/account/one",
		"https://ca.example/account/%0d%0a",
		"https://ca.example/account/one?cursor=%0d%0a",
		"https://ca.example/account/one?cursor=2\n",
		"https://ca.example/account/one?cursor=hello world",
		"https://café.example/account/one",
		"https://ca.example/account/one\u202e",
		"https://ca.example/account/" + strings.Repeat("x", 2048),
	} {
		if validAccountURL(value) {
			t.Fatalf("unsafe account URL accepted: %q", value)
		}
	}
}

func TestDirectoryStateAllowsOpaqueQueryAndRootPath(t *testing.T) {
	record := Record{
		FormatVersion: 1,
		DirectoryURL:  "https://ca.example?tenant=%2Falpha",
		KeyDigest:     DigestKey([]byte("key")),
		Phase:         Prepared,
	}
	if !validRecord(record) {
		t.Fatal("valid RFC directory URL rejected")
	}
	record.DirectoryURL = "https://ca.example:/?tenant=alpha"
	if validRecord(record) {
		t.Fatal("directory URL with empty explicit port accepted")
	}
}

func TestGenericAccountStateIsDurableAndSeparate(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(root); err == nil {
		t.Fatal("second account writer acquired the state lock")
	}
	key := []byte("test account key material")
	if err := store.CreateKey(key); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateKey(key); err == nil {
		t.Fatal("account key was replaced")
	}
	record := Record{
		FormatVersion: 1, DirectoryURL: "https://ca.example/directory",
		KeyDigest: DigestKey(key), Phase: Prepared,
	}
	if err := store.SaveRecord(record); err != nil {
		t.Fatal(err)
	}
	record.Phase = CreationUncertain
	if err := store.SaveRecord(record); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	loadedKey, err := store.ReadKey()
	if err != nil || string(loadedKey) != string(key) {
		t.Fatal("account key changed across restart", err)
	}
	loaded, err := store.ReadRecord()
	if err != nil || !reflect.DeepEqual(loaded, record) {
		t.Fatal("uncertain account state was lost", err)
	}
	for _, name := range []string{"generic-account-key.pem", "generic-account.json"} {
		info, err := os.Stat(filepath.Join(root, name))
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("account file %s is not owner-only: %v", name, err)
		}
	}
}

func TestGenericAccountStateRejectsAmbiguousOrMixedState(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	path := filepath.Join(root, "generic-account.json")
	for _, data := range []string{
		`{"formatVersion":1,"formatVersion":1}`,
		`{"formatVersion":1,"FormatVersion":1}`,
		`{"formatVersion":1,"directoryURL":"https://ca.example/directory","keyDigest":"bad","phase":"active"}`,
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := store.ReadRecord(); err == nil {
			t.Fatal("ambiguous account state was accepted")
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".lock"), []byte("MTC"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(root); err == nil {
		t.Fatal("MTC state directory was accepted for generic ACME")
	}
}

func TestGenericAccountStateRejectsInvalidPhaseFields(t *testing.T) {
	valid := Record{
		FormatVersion: 1,
		DirectoryURL:  "https://ca.example/directory",
		KeyDigest:     DigestKey([]byte("key")),
		AccountURL:    "https://ca.example/account/1",
		Phase:         Active,
	}
	if !validRecord(valid) {
		t.Fatal("valid account record rejected")
	}
	withQuery := valid
	withQuery.AccountURL = "https://ca.example/account/%7Eone?cursor=2"
	if !validRecord(withQuery) {
		t.Fatal("RFC resource account URL with exact query rejected")
	}
	for _, sample := range []struct {
		name       string
		accountURL string
		contacts   []string
	}{
		{name: "insecure URL", accountURL: "http://ca.example/account/1"},
		{name: "encoded controls", accountURL: "https://ca.example/account/1?other=%0d%0a"},
		{name: "stale contacts", accountURL: valid.AccountURL,
			contacts: []string{"mailto:stale@example.org"}},
	} {
		changed := valid
		changed.AccountURL = sample.accountURL
		changed.Contacts = sample.contacts
		if validRecord(changed) {
			t.Fatalf("%s accepted: %#v", sample.name, changed)
		}
	}
}

func TestGenericAccountStateRejectsUnprotectedDirectory(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(root); err == nil {
		t.Fatal("group-readable state directory was accepted")
	}
}

func TestGenericAccountStateRejectsSymlinkAndReadableKey(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(root, "generic-account-key.pem")
	if err := os.Symlink(target, keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReadKey(); err == nil {
		t.Fatal("symlink account key was accepted")
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := store.ReadKey(); err != nil || string(data) != "private" {
		t.Fatalf("cannot read owner-only account key: %v", err)
	}
	// Set permissions after creation so the caller's umask cannot remove them.
	for _, mode := range []os.FileMode{0640, 0604, 0644} {
		if err := os.Chmod(keyPath, mode); err != nil {
			t.Fatal(err)
		}
		if data, err := store.ReadKey(); err != ErrState || data != nil {
			t.Fatalf("expected refusal for account key mode %04o, got %v", mode, err)
		}
	}
}
