// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package control sends bounded, single-operation requests to the subscriber's
// local MTC server. The Unix peer identity is checked before any secret is sent.
package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	Version       = 1
	MaxFrameBytes = 3 << 20
)

var ErrControl = errors.New("MTC local control unavailable or invalid")

type Request struct {
	Version            int    `json:"version"`
	OperationID        string `json:"operationID"`
	Operation          string `json:"operation"`
	Domain             string `json:"domain,omitempty"`
	Token              string `json:"token,omitempty"`
	Thumbprint         string `json:"thumbprint,omitempty"`
	Authorization      string `json:"authorization,omitempty"`
	Expires            string `json:"expires,omitempty"`
	PrivateKey         string `json:"privateKey,omitempty"`
	Standalone         string `json:"standalone,omitempty"`
	Relative           string `json:"relative,omitempty"`
	PolicyDigest       string `json:"policyDigest,omitempty"`
	ExpectedGeneration string `json:"expectedGeneration,omitempty"`
	ExpectedSerial     string `json:"expectedSerial,omitempty"`
	ExpectedTBSDigest  string `json:"expectedTBSDigest,omitempty"`
	ExpectedLandmarkID string `json:"expectedLandmarkID,omitempty"`
}

type Response struct {
	Version     int    `json:"version"`
	OperationID string `json:"operationID"`
	Code        string `json:"code"`
	Generation  string `json:"generation,omitempty"`
	Serial      string `json:"serial,omitempty"`
	TBSDigest   string `json:"tbsDigest,omitempty"`
	LandmarkID  string `json:"landmarkID,omitempty"`
	ActivatedAt string `json:"activatedAt,omitempty"`
	Stage       string `json:"stage,omitempty"`
}

// Client owns no long-lived connection. The socket must belong to the CLI UID
// in an owner-only directory; its peer must also have that UID.
type Client struct {
	SocketPath string
	Timeout    time.Duration
}

func (client Client) Do(ctx context.Context, request Request) (Response, error) {
	if ctx == nil || ctx.Err() != nil || client.Timeout <= 0 ||
		!filepath.IsAbs(client.SocketPath) || !securePath(client.SocketPath) ||
		!validOperationID(request.OperationID) || request.Version != Version {
		return Response{}, ErrControl
	}
	encoded, err := json.Marshal(request)
	if err != nil || len(encoded) == 0 || len(encoded) > MaxFrameBytes {
		return Response{}, ErrControl
	}
	defer clear(encoded)
	deadline := time.Now().Add(client.Timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	connection, err := (&net.Dialer{}).DialContext(ctx, "unix", client.SocketPath)
	if err != nil {
		return Response{}, ErrControl
	}
	defer connection.Close()
	stopCancellation := context.AfterFunc(ctx, func() {
		_ = connection.Close()
	})
	defer stopCancellation()
	unix, ok := connection.(*net.UnixConn)
	if !ok || !samePeerUID(unix) || connection.SetDeadline(deadline) != nil {
		return Response{}, ErrControl
	}
	if err := writeFrame(connection, encoded); err != nil {
		return Response{}, ErrControl
	}
	if unix.CloseWrite() != nil {
		return Response{}, ErrControl
	}
	reply, err := readFrame(connection)
	if err != nil {
		return Response{}, ErrControl
	}
	var response Response
	if !uniqueResponseFields(reply) {
		return Response{}, ErrControl
	}
	decoder := json.NewDecoder(bytes.NewReader(reply))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&response) != nil || decoder.Decode(new(any)) != io.EOF ||
		response.Version != Version || response.OperationID != request.OperationID ||
		!validCode(response.Code) {
		return Response{}, ErrControl
	}
	return response, nil
}

func uniqueResponseFields(data []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return false
		}
		seen[name] = true
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
	}
	end, err := decoder.Token()
	return err == nil && end == json.Delim('}') &&
		decoder.Decode(new(any)) == io.EOF
}

func securePath(path string) bool {
	parent := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent {
		return false
	}
	dir, err := os.Lstat(parent)
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 ||
		!sameOwner(dir) {
		return false
	}
	socket, err := os.Lstat(path)
	return err == nil && socket.Mode()&os.ModeSocket != 0 &&
		socket.Mode().Perm()&0077 == 0 && sameOwner(socket)
}

func sameOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Getuid())
}

func samePeerUID(connection *net.UnixConn) bool {
	raw, err := connection.SyscallConn()
	if err != nil {
		return false
	}
	var credential *syscall.Ucred
	var controlErr error
	if err := raw.Control(func(fd uintptr) {
		credential, controlErr = syscall.GetsockoptUcred(int(fd),
			syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || controlErr != nil || credential == nil {
		return false
	}
	return credential.Uid == uint32(os.Getuid())
}

func validOperationID(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 16 &&
		base64.RawURLEncoding.EncodeToString(decoded) == value
}

func validCode(value string) bool {
	switch value {
	case "ok", "invalid", "unavailable", "rejected", "unconfigured", "superseded":
		return true
	default:
		return false
	}
}

func writeFrame(writer io.Writer, body []byte) error {
	if len(body) == 0 || len(body) > MaxFrameBytes {
		return ErrControl
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(body)))
	for _, part := range [][]byte{header[:], body} {
		for len(part) != 0 {
			count, err := writer.Write(part)
			if err != nil || count <= 0 || count > len(part) {
				return ErrControl
			}
			part = part[count:]
		}
	}
	return nil
}

func readFrame(reader io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, ErrControl
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > MaxFrameBytes {
		return nil, ErrControl
	}
	data := make([]byte, int(length))
	if _, err := io.ReadFull(reader, data); err != nil {
		clear(data)
		return nil, ErrControl
	}
	return data, nil
}
