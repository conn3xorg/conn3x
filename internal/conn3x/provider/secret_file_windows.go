// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"os"
)

// readSecretFile reads a file holding a password, named by attr in errors.
// Windows keeps who can read a file in its ACL, not in mode bits, so the
// owner and permission checks the other systems make are left out.
func readSecretFile(attr, path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", attr, err)
	}
	return b, nil
}
