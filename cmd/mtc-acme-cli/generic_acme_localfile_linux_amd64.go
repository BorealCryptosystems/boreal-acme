//go:build linux && amd64

// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var errGenericLocalFile = errors.New("unsafe or invalid local ACME file")

// readGenericLocalFile pins every directory component before opening the
// final regular file. An owner-only input also requires the CLI UID, one link
// and 0600-or-stricter permissions. Public certificate input retains its
// previous readable-regular-file policy. A process with this UID can still
// replace its own path entries; it must not share the CLI's identity.
func readGenericLocalFile(path string, maximum int, ownerOnly bool) (data []byte, result error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		len(path) > 4096 || maximum <= 0 || maximum > 2<<20 {
		return nil, errGenericLocalFile
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < 1 || len(parts) > 128 {
		return nil, errGenericLocalFile
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, errGenericLocalFile
		}
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|
		syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errGenericLocalFile
	}
	parent := os.NewFile(uintptr(fd), "ACME local input root")
	defer func() {
		if err := parent.Close(); err != nil {
			clear(data)
			data = nil
			result = errors.Join(result, errGenericLocalFile)
		}
	}()
	if !trustedGenericLocalAncestor(fd) {
		return nil, errGenericLocalFile
	}
	for _, part := range parts[:len(parts)-1] {
		nextFD, openErr := syscall.Openat(int(parent.Fd()), part,
			syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_DIRECTORY|
				syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if openErr != nil {
			return nil, errGenericLocalFile
		}
		if !trustedGenericLocalAncestor(nextFD) {
			_ = syscall.Close(nextFD)
			return nil, errGenericLocalFile
		}
		next := os.NewFile(uintptr(nextFD), "ACME local input directory")
		if err := parent.Close(); err != nil {
			_ = next.Close()
			return nil, errGenericLocalFile
		}
		parent = next
	}
	fileFD, err := syscall.Openat(int(parent.Fd()), parts[len(parts)-1],
		syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errGenericLocalFile
	}
	file := os.NewFile(uintptr(fileFD), "ACME local input file")
	var stat syscall.Stat_t
	if syscall.Fstat(fileFD, &stat) != nil ||
		stat.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		stat.Size <= 0 || stat.Size > int64(maximum) ||
		ownerOnly && (stat.Uid != uint32(os.Getuid()) ||
			stat.Nlink != 1 || stat.Mode&0077 != 0) {
		_ = file.Close()
		return nil, errGenericLocalFile
	}
	data, readErr := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(data) == 0 || len(data) > maximum {
		clear(data)
		return nil, errGenericLocalFile
	}
	return data, nil
}

func trustedGenericLocalAncestor(fd int) bool {
	var stat syscall.Stat_t
	if syscall.Fstat(fd, &stat) != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
		(stat.Uid != 0 && stat.Uid != uint32(os.Getuid())) {
		return false
	}
	return stat.Mode&0022 == 0 ||
		stat.Uid == 0 && stat.Mode&syscall.S_ISVTX != 0
}
