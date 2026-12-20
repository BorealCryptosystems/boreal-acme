// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package genericstate

import (
	"bytes"
	"encoding/json"
	"io"
	"syscall"
)

const authorizationIntentFile = "generic-authz-intent.json"
const maxAuthorizationIntentBytes = 4 << 10

// AuthorizationIntent records an authorization mutation before the signed
// request is sent. An unresolved intent prevents an automatic second POST.
type AuthorizationIntent struct {
	FormatVersion    int    `json:"formatVersion"`
	Operation        string `json:"operation"`
	AccountURL       string `json:"accountURL"`
	AuthorizationURL string `json:"authorizationURL,omitempty"`
	Identifier       string `json:"identifier,omitempty"`
	KnownResultURL   string `json:"knownResultURL,omitempty"`
}

func (s *Store) CreateAuthorizationIntent(intent AuthorizationIntent) error {
	if !validAuthorizationIntent(intent) {
		return ErrState
	}
	data, err := json.Marshal(intent)
	if err != nil || len(data) > maxAuthorizationIntentBytes {
		return ErrState
	}
	return s.writeExclusive(authorizationIntentFile, data)
}

func (s *Store) ReadAuthorizationIntent() (AuthorizationIntent, error) {
	data, err := s.read(authorizationIntentFile, maxAuthorizationIntentBytes)
	if err != nil {
		return AuthorizationIntent{}, err
	}
	if !validAuthorizationIntentFields(data) {
		return AuthorizationIntent{}, ErrState
	}
	var intent AuthorizationIntent
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&intent) != nil || decoder.Decode(new(any)) != io.EOF ||
		!validAuthorizationIntent(intent) {
		return AuthorizationIntent{}, ErrState
	}
	return intent, nil
}

func (s *Store) SetKnownAuthorizationResult(expected AuthorizationIntent,
	resultURL string,
) (AuthorizationIntent, error) {
	current, err := s.ReadAuthorizationIntent()
	if err != nil || current != expected || current.KnownResultURL != "" ||
		!validExactStateURL(resultURL, true) {
		return AuthorizationIntent{}, ErrState
	}
	current.KnownResultURL = resultURL
	data, err := json.Marshal(current)
	if err != nil || len(data) > maxAuthorizationIntentBytes {
		return AuthorizationIntent{}, ErrState
	}
	if err := s.writeAtomic(authorizationIntentFile, data); err != nil {
		return AuthorizationIntent{}, err
	}
	return current, nil
}

func (s *Store) ClearAuthorizationIntent(expected AuthorizationIntent) error {
	current, err := s.ReadAuthorizationIntent()
	if err != nil || current != expected {
		return ErrState
	}
	if err := syscall.Unlinkat(int(s.root.Fd()), authorizationIntentFile); err != nil {
		return err
	}
	return s.root.Sync()
}

func validAuthorizationIntent(intent AuthorizationIntent) bool {
	if intent.FormatVersion != 1 || !validExactStateURL(intent.AccountURL, true) ||
		(intent.KnownResultURL != "" && !validExactStateURL(intent.KnownResultURL, true)) {
		return false
	}
	switch intent.Operation {
	case "preauthorize":
		return intent.AuthorizationURL == "" && intent.Identifier != "" &&
			len(intent.Identifier) <= 253
	case "deactivate":
		return intent.Identifier == "" && intent.AuthorizationURL != "" &&
			validExactStateURL(intent.AuthorizationURL, true) &&
			(intent.KnownResultURL == "" || intent.KnownResultURL == intent.AuthorizationURL)
	default:
		return false
	}
}

func validAuthorizationIntentFields(data []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool)
	for decoder.More() {
		field, err := decoder.Token()
		name, ok := field.(string)
		if err != nil || !ok || seen[name] {
			return false
		}
		seen[name] = true
		switch name {
		case "formatVersion", "operation", "accountURL", "authorizationURL",
			"identifier", "knownResultURL":
		default:
			return false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
	}
	end, err := decoder.Token()
	return err == nil && end == json.Delim('}') && decoder.Decode(new(any)) == io.EOF
}
