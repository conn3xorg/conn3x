// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"strings"
	"testing"
)

// On Windows a password file's handle, opened without following a
// reparse point, must be a plain file of at most 4096 bytes.
func TestSecretFileAttrs(t *testing.T) {
	if err := secretFileAttrs("password_file", `C:\pw`, true, 0x20, 12); err != nil { // FILE_ATTRIBUTE_ARCHIVE
		t.Fatalf("a plain file: %v", err)
	}
	for name, c := range map[string]struct {
		disk  bool
		attrs uint32
		size  int64
		want  string
	}{
		"a pipe or a device": {false, 0, 0, "isn't a file on disk"},
		"a symlink":          {true, fileAttributeReparsePoint, 0, "symlink or another reparse point"},
		"a junction":         {true, fileAttributeReparsePoint | fileAttributeDirectory, 0, "symlink or another reparse point"},
		"a directory":        {true, fileAttributeDirectory, 0, "isn't a regular file"},
		"over 4 KB":          {true, 0x20, maxSecretFile + 1, "more than 4096 bytes"},
	} {
		if err := secretFileAttrs("become_password_file", `C:\pw`, c.disk, c.attrs, c.size); err == nil || !strings.HasPrefix(err.Error(), `become_password_file C:\pw`) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
