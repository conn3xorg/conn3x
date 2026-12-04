// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The vault password comes from -vault-password-file, or else
// $ANSIBLE_VAULT_PASSWORD_FILE, trimmed as Ansible trims it. An empty or
// executable file is refused: Ansible runs the latter as a script (#1641).
func TestRunVaultPassword(t *testing.T) {
	dir := t.TempDir()
	file := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	plain := file("pw", "  testpw\r\n", 0o600)
	t.Setenv("ANSIBLE_VAULT_PASSWORD_FILE", "")
	if got, err := vaultPassword(plain); err != nil || string(got) != "testpw" {
		t.Errorf("flag: %q, %v", got, err)
	}
	if got, err := vaultPassword(""); err != nil || got != nil {
		t.Errorf("neither: %q, %v", got, err)
	}
	t.Setenv("ANSIBLE_VAULT_PASSWORD_FILE", plain)
	if got, err := vaultPassword(""); err != nil || string(got) != "testpw" {
		t.Errorf("env: %q, %v", got, err)
	}
	if _, err := vaultPassword(file("empty", " \n", 0o600)); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Errorf("empty: %v", err)
	}
	if _, err := vaultPassword(file("script", "#!/bin/sh\necho pw\n", 0o700)); err == nil || !strings.Contains(err.Error(), "is executable") {
		t.Errorf("script: %v", err)
	}
	if got := runFlagHint("J"); !strings.Contains(got, "-vault-password-file") {
		t.Errorf("hint for -J: %q", got)
	}

	// With the password, the encrypted vars file reads, and there's no warning.
	inv := filepath.Join("..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "vaultinv", "inv.ini")
	for _, pw := range []string{"", plain} {
		t.Setenv("ANSIBLE_VAULT_PASSWORD_FILE", "")
		var out, errOut bytes.Buffer
		o := runOptions{inventory: inv, pattern: "all", listHosts: true, forks: 1, vaultPasswordFile: pw}
		if code := runRun(context.Background(), o, &out, &errOut); code != 0 || !strings.Contains(out.String(), "hosts (1)") {
			t.Fatalf("password %q: exit %d, %q, %q", pw, code, out.String(), errOut.String())
		}
		if warned := strings.Contains(errOut.String(), "encrypted with Ansible Vault"); warned != (pw == "") {
			t.Errorf("password %q: stderr %q", pw, errOut.String())
		}
	}
}
