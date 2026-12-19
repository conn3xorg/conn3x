// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Where there are no mode bits, as on Windows, a password file must still
// be a regular file, not a symlink, and at most 4096 bytes.
func TestPlainSecretFile(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "ok")
	big := filepath.Join(dir, "big")
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(ok, []byte("Secret-Pw\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, make([]byte, maxSecretFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, err := openPlainSecretFile("password_file", ok); err != nil {
		t.Fatalf("a regular file: %v", err)
	} else {
		f.Close()
	}
	symlink := os.Symlink(ok, link) == nil // Windows needs Developer Mode for one
	for name, c := range map[string]struct{ path, want string }{
		"a directory": {dir, "isn't a regular file"},
		"over 4 KB":   {big, "more than 4096 bytes"},
		"a symlink":   {link, "symlink or another reparse point"},
	} {
		if name == "a symlink" && !symlink {
			continue
		}
		if _, err := openPlainSecretFile("become_password_file", c.path); err == nil || !strings.HasPrefix(err.Error(), "become_password_file "+c.path) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
