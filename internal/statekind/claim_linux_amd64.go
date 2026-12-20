// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package statekind binds a state directory to one of the independent CLI
// stores. The marker is permanent; an incomplete marker fails closed.
package statekind

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
)

type Kind string

const (
	MTC         Kind = "mtc"
	GenericACME Kind = "generic-acme"
	MTCAccount  Kind = "mtc-account"
	MTCClient   Kind = "mtc-client"
)

const markerName = ".state-kind"

var ErrKind = errors.New("state directory belongs to another store or has an incomplete marker")

// Claim permanently binds an owner-only directory to kind. forbidden names
// identify another store's files and prevent cross-profile state reuse.
// The caller owns directory and keeps its own store lock independently.
func Claim(directory *os.File, kind Kind, forbidden ...string) error {
	if directory == nil || (kind != MTC && kind != GenericACME && kind != MTCAccount && kind != MTCClient) || len(forbidden) == 0 {
		return ErrKind
	}
	rootFD := int(directory.Fd())
	for _, name := range forbidden {
		if name == "" || name == "." || name == ".." ||
			strings.ContainsAny(name, "/\x00") {
			return ErrKind
		}
		forbiddenFD, err := syscall.Openat(rootFD, name,
			syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err == nil {
			_ = syscall.Close(forbiddenFD)
			return ErrKind
		}
		if !errors.Is(err, os.ErrNotExist) {
			return ErrKind
		}
	}
	markerFD, err := syscall.Openat(rootFD, markerName,
		syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err == nil {
		marker := os.NewFile(uintptr(markerFD), markerName)
		return writeMarker(directory, marker, kind)
	}
	if !errors.Is(err, syscall.EEXIST) {
		return ErrKind
	}
	markerFD, err = syscall.Openat(rootFD, markerName,
		syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ErrKind
	}
	marker := os.NewFile(uintptr(markerFD), markerName)
	defer marker.Close()
	if !secureMarker(marker) {
		return ErrKind
	}
	content, err := io.ReadAll(io.LimitReader(marker, 32))
	if err != nil || !bytes.Equal(content, []byte(kind+"\n")) {
		return ErrKind
	}
	return nil
}

func writeMarker(directory, marker *os.File, kind Kind) (result error) {
	defer func() {
		if err := marker.Close(); err != nil {
			result = ErrKind
		}
	}()
	content := string(kind) + "\n"
	n, err := marker.WriteString(content)
	if err != nil || n != len(content) {
		return ErrKind
	}
	if err := marker.Sync(); err != nil {
		return ErrKind
	}
	if err := directory.Sync(); err != nil {
		return ErrKind
	}
	return nil
}

func secureMarker(marker *os.File) bool {
	info, err := marker.Stat()
	if err != nil || !info.Mode().IsRegular() ||
		info.Mode().Perm()&0077 != 0 || info.Size() <= 0 || info.Size() > 32 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Getuid()) && stat.Nlink == 1
}
