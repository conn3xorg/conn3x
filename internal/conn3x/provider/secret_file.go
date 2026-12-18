// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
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

// CheckSecretFile checks a password file as reading it would, without
// reading it, so conn3x run can name its flag in the error.
func CheckSecretFile(attr, path string) error {
	f, err := openSecretFile(attr, expandHome(path))
	if err == nil {
		f.Close()
	}
	return err
}
