// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An IOS play's enable password from group_vars reaches no file convert
// writes, nor what it prints; the ssh block points at a file instead
// (#2327).
func TestConvertIOSBecomePasswordNotWritten(t *testing.T) {
	const secret = "ZZSenable9x"
	src, out := t.TempDir(), t.TempDir()
	for p, s := range map[string]string{
		"site.yml":               "- hosts: routers\n  gather_facts: false\n  connection: network_cli\n  become: true\n  become_method: enable\n  tasks:\n    - cisco.ios.ios_config: {lines: ['ntp server 192.0.2.10']}\n",
		"hosts.ini":              "[routers]\nr1 ansible_host=192.0.2.1\n",
		"group_vars/routers.yml": "ansible_become_password: " + secret + "\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(src, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, errOut bytes.Buffer
	if code := runConvert(filepath.Join(src, "site.yml"), filepath.Join(src, "hosts.ini"), filepath.Join(out, "site.tf"), false, &stdout, &errOut); code != 3 {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	if strings.Contains(stdout.String()+errOut.String(), secret) {
		t.Errorf("printed the secret:\n%s%s", stdout.String(), errOut.String())
	}
	var all string
	err := filepath.WalkDir(out, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if strings.Contains(string(b), secret) {
			t.Errorf("%s holds the secret:\n%s", p, b)
		}
		all += string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(all, "become_password_file = var.become_password_file") {
		t.Errorf("no become_password_file in the output:\n%s", all)
	}
}

// A sudo play's become password from group_vars reaches no file convert
// writes, nor what it prints; the ssh block points at a file instead, and
// the output passes init and validate (#2419).
func TestConvertSudoBecomePasswordValidates(t *testing.T) {
	const secret = "ZZSsudo5t"
	src, out := t.TempDir(), t.TempDir()
	for p, s := range map[string]string{
		"site.yml":           "- hosts: web\n  become: true\n  tasks:\n    - lineinfile: {path: /tmp/t, line: x, create: true}\n",
		"hosts.ini":          "[web]\nh1 ansible_host=192.0.2.1\n",
		"group_vars/web.yml": "ansible_sudo_pass: " + secret + "\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(src, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, errOut bytes.Buffer
	if code := runConvert(filepath.Join(src, "site.yml"), filepath.Join(src, "hosts.ini"), filepath.Join(out, "main.tf"), false, &stdout, &errOut); code != 3 {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	if strings.Contains(stdout.String()+errOut.String(), secret) {
		t.Errorf("printed the secret:\n%s%s", stdout.String(), errOut.String())
	}
	b, err := os.ReadFile(filepath.Join(out, "main.tf"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), secret) || !strings.Contains(string(b), "become_password_file = var.become_password_file") {
		t.Fatalf("want become_password_file and no secret:\n%s", b)
	}
	validates(t, out)
}

// A sudo password set with Ansible Vault in group_vars, inline or in a
// file encrypted whole, reaches no file convert writes, nor what it prints,
// not even as ciphertext; the ssh block points at a file, and the output
// passes init and validate (#2423).
func TestConvertSudoVaultBecomePasswordValidates(t *testing.T) {
	const cipher = "ZZSvaultcipher8w"
	for name, gv := range map[string]string{
		"inline": "ansible_become_password: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  " + cipher + "\n",
		"whole":  "$ANSIBLE_VAULT;1.1;AES256\n" + cipher + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			src, out := t.TempDir(), t.TempDir()
			for p, s := range map[string]string{
				"site.yml":           "- hosts: web\n  become: true\n  tasks:\n    - package: {name: nginx}\n    - service: {name: nginx, state: started}\n",
				"hosts.ini":          "[web]\nh1 ansible_host=192.0.2.1\n",
				"group_vars/web.yml": gv,
			} {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(src, p)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(src, p), []byte(s), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var stdout, errOut bytes.Buffer
			if code := runConvert(filepath.Join(src, "site.yml"), filepath.Join(src, "hosts.ini"), filepath.Join(out, "main.tf"), false, &stdout, &errOut); code != 3 {
				t.Fatalf("exited %d: %s", code, errOut.String())
			}
			for _, s := range []string{cipher, "$ANSIBLE_VAULT", "AES256"} {
				if strings.Contains(stdout.String()+errOut.String(), s) {
					t.Errorf("printed %s:\n%s%s", s, stdout.String(), errOut.String())
				}
			}
			b, err := os.ReadFile(filepath.Join(out, "main.tf"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), cipher) || strings.Contains(string(b), "$ANSIBLE_VAULT") || !strings.Contains(string(b), "become_password_file = var.become_password_file") {
				t.Fatalf("want become_password_file and no ciphertext:\n%s", b)
			}
			// The steps are written, not left commented out, so validate
			// reads the ssh block and needs the variable.
			if !strings.Contains(string(b), "step \"package\"") || !strings.Contains(string(b), "step \"service\"") {
				t.Fatalf("want the package and service steps written:\n%s", b)
			}
			validates(t, out)
		})
	}
}
