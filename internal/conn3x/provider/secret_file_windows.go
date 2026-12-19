// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import "os"

// openSecretFile opens a file holding a password, named by attr in
// errors, as openPlainSecretFile does. Windows keeps who can read a file
// in its ACL, not in mode bits, and reading an ACL well takes more than a
// check here can promise, so restricting it is left to its ACL, and to
// you.
func openSecretFile(attr, path string) (*os.File, error) {
	return openPlainSecretFile(attr, path)
}
