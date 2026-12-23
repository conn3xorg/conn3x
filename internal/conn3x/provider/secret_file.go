// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"bytes"
	"fmt"
	"io"
)

// maxSecretFile is the most a password file may hold. A password is far
// less; a bigger file is the wrong file.
const maxSecretFile = 4096

func tooBig(attr, path string) error {
	return fmt.Errorf("%s %s holds more than %d bytes, which is more than a password; point %s at the file holding only the password", attr, path, maxSecretFile, attr)
}

// readSecretFile reads a password file that openSecretFile accepts. An
// error never holds the file's content.
func readSecretFile(attr, path string) ([]byte, error) {
	f, err := openSecretFile(attr, path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSecretFile+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", attr, err)
	}
	if len(b) > maxSecretFile { // it grew after the open
		clear(b)
		return nil, tooBig(attr, path)
	}
	return b, nil
}

// readBecomePassword reads sudo's or enable's password from
// become_password_file, checked as password_file is, with one trailing
// line ending off.
func readBecomePassword(file string) ([]byte, error) {
	raw, err := readSecretFile("become_password_file (or -become-password-file)", expandHome(file))
	if err != nil {
		return nil, err
	}
	pw := bytes.TrimRight(raw, "\r\n")
	if bytes.ContainsAny(pw, "\r\n") {
		clear(raw)
		// A second line would be typed after the password, as a command.
		return nil, fmt.Errorf("become_password_file (or -become-password-file) %s holds more than one line; put only the password in it", file)
	}
	return pw, nil
}

// Windows file attributes secretFileAttrs reads, as in winnt.h.
const (
	fileAttributeDirectory    = 0x10
	fileAttributeReparsePoint = 0x400
)

// secretFileAttrs checks what Windows says of a password file it has
// opened without following a reparse point: a file on disk, not a pipe or
// a device, not a symlink or other reparse point, not a directory, and at
// most 4096 bytes. It is kept here, untagged, so every system's tests run
// it.
func secretFileAttrs(attr, path string, disk bool, attrs uint32, size int64) error {
	switch {
	case !disk:
		return fmt.Errorf("%s %s isn't a file on disk, such as a pipe or a device, which Conn3x won't read a password from; point it at a regular file", attr, path)
	case attrs&fileAttributeReparsePoint != 0:
		return fmt.Errorf("%s %s is a symlink or another reparse point, which Conn3x won't read a password through; point it at the file itself", attr, path)
	case attrs&fileAttributeDirectory != 0:
		return fmt.Errorf("%s %s isn't a regular file; put the password in one", attr, path)
	case size > maxSecretFile:
		return tooBig(attr, path)
	}
	return nil
}

// CheckSecretFile checks a password file as reading it would, without
// reading it, so conn3x run can name its flag in the error.
func CheckSecretFile(attr, path string) error {
	f, err := openSecretFile(attr, expandHome(path))
	if err == nil {
		f.Close()
	}
	return err
}
