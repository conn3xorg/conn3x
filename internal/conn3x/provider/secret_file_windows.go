// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"os"
)

// openSecretFile opens a file holding a password, named by attr in
// errors. Windows keeps who can read a file in its ACL, not in mode bits,
// so the owner and permission checks the other systems make are left out:
// restrict the file with its ACL.
func openSecretFile(attr, path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", attr, err)
	}
	if fi, err := f.Stat(); err == nil && fi.Size() > maxSecretFile {
		f.Close()
		return nil, tooBig(attr, path)
	}
	return f, nil
}
