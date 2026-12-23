// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build !windows

package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/modules/eos"
	"github.com/opentofu/opentofu/internal/conn3x/modules/ios"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// password_file and become_password_file are read only from a regular
// file the user owns, with no group or other bits, and never through a
// symlink; each refusal names the setting and the file and how to fix it,
// and never holds the password.
func TestPasswordFilePermissions(t *testing.T) {
	for attr, read := range map[string]func(string) ([]byte, error){"password_file": readPasswordFile, "become_password_file": readBecomePassword} {
		t.Run(attr, func(t *testing.T) { testSecretFile(t, attr, read) })
	}
}

func testSecretFile(t *testing.T, attr string, readPasswordFile func(string) ([]byte, error)) {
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
		// Each names the flag the path may have come from, too.
		if err == nil || !strings.HasPrefix(err.Error(), attr+" (or -"+strings.ReplaceAll(attr, "_", "-")+") "+path+" ") || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "chmod 600 "+path) || strings.Contains(err.Error(), "Secret-Pw") {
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
	if err := CheckSecretFile(attr, big); err == nil || !strings.Contains(err.Error(), "more than 4096 bytes") {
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

// An EOS enable password goes through the same check.
func TestEOSEnablePasswordFileChecked(t *testing.T) {
	pw := filepath.Join(t.TempDir(), "enable")
	if err := os.WriteFile(pw, []byte("EnPass1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conn := fullSSH(cty.ObjectVal(map[string]cty.Value{"host": cty.StringVal("sw1"), "become": cty.True, "become_password_file": cty.StringVal(pw)}))
	d, err := eosEnable(nil, conn)
	if e, ok := d.(eos.Enable); err != nil || !ok || string(e.Password) != "EnPass1" {
		t.Fatalf("0600: %#v, %v", d, err)
	}
	if err := os.Chmod(pw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := eosEnable(nil, conn); err == nil || !strings.HasPrefix(err.Error(), "become_password_file (or -become-password-file) "+pw) {
		t.Fatalf("0644: %v", err)
	}
}

// So does an IOS one, and without become the login is left as it is.
func TestIOSEnablePasswordFileChecked(t *testing.T) {
	pw := filepath.Join(t.TempDir(), "enable")
	if err := os.WriteFile(pw, []byte("EnPass1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conn := fullSSH(cty.ObjectVal(map[string]cty.Value{"host": cty.StringVal("r1"), "become": cty.True, "become_password_file": cty.StringVal(pw)}))
	d, err := iosEnable(nil, conn)
	if e, ok := d.(ios.Enable); err != nil || !ok || string(e.Password) != "EnPass1" {
		t.Fatalf("0600: %#v, %v", d, err)
	}
	if err := os.Chmod(pw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := iosEnable(nil, conn); err == nil || !strings.HasPrefix(err.Error(), "become_password_file (or -become-password-file) "+pw) {
		t.Fatalf("0644: %v", err)
	}
	// A second line would be typed as a command after the password.
	if err := os.Chmod(pw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pw, []byte("S3cret-x\nreload\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := iosEnable(nil, conn); err == nil || !strings.Contains(err.Error(), "more than one line") || strings.Contains(err.Error(), "S3cret") || strings.Contains(err.Error(), "reload") {
		t.Fatalf("two lines: %v", err)
	}
	if err := os.WriteFile(pw, []byte("S3cret-x\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := iosEnable(nil, conn); err != nil {
		t.Fatalf("one line with CRLF: %v", err)
	}

	// The confirm login goes through enable too; Junos's doesn't.
	if d, err := iosPlatform.login(&ssh.Client{}, conn); err != nil {
		t.Fatal(err)
	} else if _, ok := d.(ios.Enable); !ok {
		t.Errorf("ios login %T", d)
	}
	if d, _ := junosPlatform.login(&ssh.Client{}, conn); func() bool { _, ok := d.(ios.Enable); return ok }() {
		t.Error("junos login went through enable")
	}

	plain := fullSSH(cty.ObjectVal(map[string]cty.Value{"host": cty.StringVal("r1")}))
	if d, err := iosEnable(nil, plain); err != nil {
		t.Fatal(err)
	} else if _, ok := d.(ios.Enable); ok {
		t.Error("enable without become")
	}
}
