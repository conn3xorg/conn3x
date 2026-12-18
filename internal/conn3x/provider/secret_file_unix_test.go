// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build !windows

package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// password_file is read only from a regular file the user owns, with no
// group or other bits, and never through a symlink; each refusal names the
// file and how to fix it, and never holds the password.
func TestPasswordFilePermissions(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("Secret-Pw\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ok := write("ok", 0o600)
	if pw, err := readPasswordFile(ok); err != nil || string(pw) != "Secret-Pw" {
		t.Fatalf("0600: %q, %v", pw, err)
	}
	if pw, err := readPasswordFile(write("ro", 0o400)); err != nil || string(pw) != "Secret-Pw" {
		t.Fatalf("0400: %q, %v", pw, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(ok, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	refused := func(name, path, want string) {
		t.Helper()
		_, err := readPasswordFile(path)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "chmod 600 "+path) || strings.Contains(err.Error(), "Secret-Pw") {
			t.Errorf("%s: %v, want it to say %q", name, err, want)
		}
	}
	refused("0644", write("world", 0o644), "can be read by others (mode 0644)")
	refused("0640", write("group", 0o640), "can be read by others (mode 0640)")
	refused("0602", write("otherwrite", 0o602), "can be read by others")
	refused("a symlink to a 0600 file", link, "is a symlink")
	refused("a directory", filepath.Join(dir, "d"), "isn't a regular file")
	big := write("big", 0o600)
	if err := os.WriteFile(big, make([]byte, maxSecretFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPasswordFile(big); err == nil || !strings.Contains(err.Error(), "more than 4096 bytes") {
		t.Errorf("a file over 4 KB: %v", err)
	}
	if err := CheckSecretFile("password_file", big); err == nil || !strings.Contains(err.Error(), "more than 4096 bytes") {
		t.Errorf("a file over 4 KB, unread: %v", err)
	}
	if err := CheckSecretFile("-password-file", filepath.Join(dir, "world")); err == nil || !strings.HasPrefix(err.Error(), "-password-file ") {
		t.Errorf("CheckSecretFile names the flag: %v", err)
	}
	uid := currentUID
	t.Cleanup(func() { currentUID = uid })
	currentUID = func() int { return uid() + 1 }
	refused("another owner", ok, "belongs to another user")
}
