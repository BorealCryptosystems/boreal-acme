// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFrameAndResponseBounds(t *testing.T) {
	for _, body := range [][]byte{nil, bytes.Repeat([]byte{'x'}, MaxFrameBytes+1)} {
		var frame bytes.Buffer
		if err := writeFrame(&frame, body); !errors.Is(err, ErrControl) {
			t.Fatal("invalid outbound frame accepted")
		}
	}
	for _, body := range [][]byte{
		[]byte(`{"version":1,"operationID":"x","code":"ok","code":"ok"}`),
		[]byte(`{"version":1,"operationID":"x","code":"ok"} trailing`),
	} {
		if uniqueResponseFields(body) {
			t.Fatalf("malformed response accepted: %s", body)
		}
	}
	if _, err := readFrame(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff})); !errors.Is(err, ErrControl) {
		t.Fatalf("oversized inbound frame accepted: %v", err)
	}
}

func TestDoChecksSocketAndReply(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "control.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	id := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16))
	request := Request{Version: Version, OperationID: id, Operation: "status"}
	client := Client{SocketPath: path, Timeout: time.Second}
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer connection.Close()
		if _, readErr := readFrame(connection); readErr != nil {
			return
		}
		var tail [1]byte
		if _, readErr := connection.Read(tail[:]); readErr != io.EOF {
			return
		}
		reply, _ := json.Marshal(Response{
			Version: Version, OperationID: id, Code: "ok", Stage: "standalone",
		})
		_ = writeFrame(connection, reply)
	}()
	response, err := client.Do(context.Background(), request)
	if err != nil || response.Stage != "standalone" {
		t.Fatalf("valid local exchange failed: %v", err)
	}
	if err := os.Chmod(directory, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Do(context.Background(), request); !errors.Is(err, ErrControl) {
		t.Fatalf("open control directory accepted: %v", err)
	}
}

func TestDoCancelsBlockedReply(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "control.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			close(ready)
			return
		}
		defer connection.Close()
		if _, readErr := readFrame(connection); readErr == nil {
			close(ready)
			var tail [1]byte
			_, _ = connection.Read(tail[:])
		} else {
			close(ready)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 16))
	result := make(chan error, 1)
	go func() {
		_, callErr := (Client{SocketPath: path, Timeout: time.Minute}).Do(ctx,
			Request{Version: Version, OperationID: id, Operation: "status"})
		result <- callErr
	}()
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("local control request did not reach socket")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, ErrControl) {
			t.Fatalf("cancelled control call returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled control call remained blocked")
	}
}
