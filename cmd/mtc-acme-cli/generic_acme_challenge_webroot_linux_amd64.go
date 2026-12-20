// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/BorealCryptosystems/boreal-acme/internal/genericstate"
)

type genericChallengeDirectory struct {
	root      *os.File
	challenge *os.File
	rootStat  syscall.Stat_t
}

func openGenericChallengeDirectory(webroot string) (_ *genericChallengeDirectory, result error) {
	if !filepath.IsAbs(webroot) || filepath.Clean(webroot) != webroot || webroot == "/" {
		return nil, errGenericChallenge
	}
	root, rootStat, err := openVerifiedGenericWebroot(webroot)
	if err != nil {
		return nil, errGenericChallenge
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, root.Close())
		}
	}()
	wellKnownFD, err := syscall.Openat(int(root.Fd()), ".well-known",
		syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errGenericChallenge
	}
	wellKnown := os.NewFile(uintptr(wellKnownFD), "ACME well-known")
	defer wellKnown.Close()
	var wellKnownStat syscall.Stat_t
	if syscall.Fstat(wellKnownFD, &wellKnownStat) != nil ||
		!trustedGenericChallengeDirectory(wellKnownStat) {
		return nil, errGenericChallenge
	}
	challengeFD, err := syscall.Openat(wellKnownFD, "acme-challenge",
		syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errGenericChallenge
	}
	challenge := os.NewFile(uintptr(challengeFD), "ACME HTTP-01 challenge directory")
	var challengeStat syscall.Stat_t
	if syscall.Fstat(challengeFD, &challengeStat) != nil ||
		!trustedGenericChallengeDirectory(challengeStat) {
		_ = challenge.Close()
		return nil, errGenericChallenge
	}
	return &genericChallengeDirectory{
		root: root, challenge: challenge, rootStat: rootStat,
	}, nil
}

// Walk every component from an already-open root. A symlink in any ancestor
// is refused, including one introduced between path checks and openat.
func openVerifiedGenericWebroot(path string) (*os.File, syscall.Stat_t, error) {
	fd, err := syscall.Open("/",
		syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, syscall.Stat_t{}, errGenericChallenge
	}
	current := os.NewFile(uintptr(fd), "ACME webroot ancestor")
	var stat syscall.Stat_t
	if syscall.Fstat(fd, &stat) != nil || !trustedGenericChallengeAncestor(stat) {
		_ = current.Close()
		return nil, syscall.Stat_t{}, errGenericChallenge
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		fd, err = syscall.Openat(int(current.Fd()), component,
			syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			_ = current.Close()
			return nil, syscall.Stat_t{}, errGenericChallenge
		}
		next := os.NewFile(uintptr(fd), "ACME webroot component")
		if syscall.Fstat(fd, &stat) != nil || !trustedGenericChallengeAncestor(stat) {
			_ = next.Close()
			_ = current.Close()
			return nil, syscall.Stat_t{}, errGenericChallenge
		}
		if err := current.Close(); err != nil {
			_ = next.Close()
			return nil, syscall.Stat_t{}, errGenericChallenge
		}
		current = next
	}
	if !trustedGenericChallengeDirectory(stat) {
		_ = current.Close()
		return nil, syscall.Stat_t{}, errGenericChallenge
	}
	return current, stat, nil
}

func trustedGenericChallengeAncestor(stat syscall.Stat_t) bool {
	return stat.Mode&syscall.S_IFMT == syscall.S_IFDIR &&
		(stat.Uid == 0 || stat.Uid == uint32(os.Getuid())) &&
		stat.Mode&0022 == 0
}

func trustedGenericChallengeDirectory(stat syscall.Stat_t) bool {
	return stat.Mode&syscall.S_IFMT == syscall.S_IFDIR &&
		stat.Uid == uint32(os.Getuid()) && stat.Mode&0022 == 0
}

func (directory *genericChallengeDirectory) Close() error {
	if directory == nil {
		return nil
	}
	return errors.Join(directory.challenge.Close(), directory.root.Close())
}

func publishGenericHTTPChallenge(identity genericstate.ChallengeIdentity,
	allowExisting bool,
) (
	publication genericstate.ChallengePublication, result error,
) {
	directory, err := openGenericChallengeDirectory(identity.Webroot)
	if err != nil {
		return publication, err
	}
	defer func() {
		result = errors.Join(result, directory.Close())
	}()
	fd, err := syscall.Openat(int(directory.challenge.Fd()), identity.Token,
		syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC,
		0600)
	if err == nil {
		file := os.NewFile(uintptr(fd), "ACME HTTP-01 proof")
		writeErr := writeGenericChallengeProof(file, []byte(identity.Proof))
		if writeErr == nil {
			writeErr = file.Chmod(0644)
		}
		if writeErr == nil {
			writeErr = file.Sync()
		}
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			removeErr := syscall.Unlinkat(int(directory.challenge.Fd()), identity.Token)
			syncErr := directory.challenge.Sync()
			return publication, errors.Join(errGenericChallenge, writeErr, closeErr,
				removeErr, syncErr)
		}
	} else if !errors.Is(err, syscall.EEXIST) || !allowExisting {
		return publication, errGenericChallenge
	}
	publication, err = inspectGenericHTTPChallenge(directory, identity, true)
	if err != nil || directory.challenge.Sync() != nil {
		return genericstate.ChallengePublication{}, errGenericChallenge
	}
	return publication, nil
}

func writeGenericChallengeProof(file *os.File, proof []byte) error {
	for len(proof) > 0 {
		count, err := file.Write(proof)
		if err != nil || count <= 0 {
			return errGenericChallenge
		}
		proof = proof[count:]
	}
	return file.Sync()
}

func inspectGenericHTTPChallenge(directory *genericChallengeDirectory,
	identity genericstate.ChallengeIdentity, publicize bool,
) (genericstate.ChallengePublication, error) {
	fd, err := syscall.Openat(int(directory.challenge.Fd()), identity.Token,
		syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return genericstate.ChallengePublication{}, os.ErrNotExist
		}
		return genericstate.ChallengePublication{}, errGenericChallenge
	}
	file := os.NewFile(uintptr(fd), "ACME HTTP-01 proof")
	defer file.Close()
	var stat syscall.Stat_t
	if syscall.Fstat(fd, &stat) != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		stat.Uid != uint32(os.Getuid()) || stat.Nlink != 1 ||
		stat.Mode&0022 != 0 || stat.Size != int64(len(identity.Proof)) {
		return genericstate.ChallengePublication{}, errGenericChallenge
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(len(identity.Proof))+1))
	if err != nil || !bytes.Equal(data, []byte(identity.Proof)) {
		return genericstate.ChallengePublication{}, errGenericChallenge
	}
	if publicize && stat.Mode&0777 != 0644 {
		if file.Chmod(0644) != nil || file.Sync() != nil ||
			syscall.Fstat(fd, &stat) != nil {
			return genericstate.ChallengePublication{}, errGenericChallenge
		}
	}
	if stat.Mode&0777 != 0644 {
		return genericstate.ChallengePublication{}, errGenericChallenge
	}
	return genericstate.ChallengePublication{
		RootDevice: uint64(directory.rootStat.Dev),
		RootInode:  uint64(directory.rootStat.Ino),
		FileDevice: uint64(stat.Dev),
		FileInode:  uint64(stat.Ino),
	}, nil
}

func ensureGenericHTTPChallenge(identity genericstate.ChallengeIdentity,
	want genericstate.ChallengePublication,
) error {
	directory, err := openGenericChallengeDirectory(identity.Webroot)
	if err != nil {
		return err
	}
	defer directory.Close()
	actual, err := inspectGenericHTTPChallenge(directory, identity, false)
	actual.Attempts = want.Attempts
	if err != nil || actual != want {
		return errGenericChallenge
	}
	return nil
}

func removeGenericHTTPChallenge(identity genericstate.ChallengeIdentity,
	want genericstate.ChallengePublication,
) (result error) {
	directory, err := openGenericChallengeDirectory(identity.Webroot)
	if err != nil {
		return err
	}
	defer func() {
		result = errors.Join(result, directory.Close())
	}()
	if uint64(directory.rootStat.Dev) != want.RootDevice ||
		uint64(directory.rootStat.Ino) != want.RootInode {
		return errGenericChallenge
	}
	actual, err := inspectGenericHTTPChallenge(directory, identity, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	actual.Attempts = want.Attempts
	if err != nil || actual != want {
		return errGenericChallenge
	}
	if err := syscall.Unlinkat(int(directory.challenge.Fd()), identity.Token); err != nil {
		return errGenericChallenge
	}
	return directory.challenge.Sync()
}
