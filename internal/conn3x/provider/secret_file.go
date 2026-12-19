// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"bytes"
	"fmt"
	"io"
	"os"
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
	raw, err := readSecretFile("become_password_file", expandHome(file))
	if err != nil {
		return nil, err
	}
	return bytes.TrimRight(raw, "\r\n"), nil
}

// openPlainSecretFile opens a password file where there are no mode bits
// to check, as on Windows: a symlink or other reparse point is refused, as
// is anything but a regular file, and the file opened must be the one
// checked. Kept here, untagged, so every system's tests run it.
func openPlainSecretFile(attr, path string) (*os.File, error) {
	link, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", attr, err)
	}
	if link.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return nil, fmt.Errorf("%s %s is a symlink or another reparse point, which Conn3x won't read a password through; point %s at the file itself", attr, path, attr)
	}
	if !link.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %s isn't a regular file; put the password in one", attr, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", attr, err)
	}
	fi, err := f.Stat()
	switch {
	case err != nil:
		err = fmt.Errorf("reading %s: %w", attr, err)
	case !os.SameFile(link, fi): // swapped between the check and the open
		err = fmt.Errorf("%s %s changed while Conn3x opened it; try again", attr, path)
	case fi.Size() > maxSecretFile:
		err = tooBig(attr, path)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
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
