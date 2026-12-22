// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A play's vars_files become values in its steps, over its vars, a later
// file winning, as Ansible's play vars_files outrank play vars (checked
// with ansible-core 2.21.3: vars {x, y, z}, a.yml {x, y}, b.yml {y} gives
// "file1 file2 vars"). What can't be read keeps the play for review, with
// a reason naming the file (#1752).
func TestConvertVarsFiles(t *testing.T) {
	// How it translates, not what the structural rule withholds (#2220).
	noFreeTextRule(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.yml"), "x: file1\ny: file1\n")
	writeFile(t, filepath.Join(dir, "b.yml"), "y: file2\n")
	writeFile(t, filepath.Join(dir, "list.yml"), "- a\n")
	convert := func(play string) Result {
		t.Helper()
		writeFile(t, filepath.Join(dir, "site.yml"), play)
		res, err := Convert(filepath.Join(dir, "site.yml"))
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	task := "  tasks:\n    - lineinfile: {path: /etc/motd, line: '{{ x }} {{ y }} {{ z }}', mode: '0644', create: true}\n"
	res := convert("- hosts: all\n  vars: {x: vars, y: vars, z: vars}\n  vars_files: [a.yml, b.yml]\n" + task)
	if hcl := string(res.HCL); res.Converted != 1 || !strings.Contains(hcl, `line   = "file1 file2 vars"`) || strings.Contains(hcl, "TODO(convert):") {
		t.Errorf("converted %d, review %+v:\n%s", res.Converted, res.Review, hcl)
	}

	// One inside the directory is fine; one out of it, made below, withholds every var, as
	// the no_log gate can't read it.
	if err := os.Symlink("a.yml", filepath.Join(dir, "inside.yml")); err != nil {
		t.Fatal(err)
	}
	if res := convert("- hosts: all\n  vars: {y: vars, z: vars}\n  vars_files: [inside.yml]\n" + task); res.Converted != 1 {
		t.Errorf("a link inside: converted %d, review %+v", res.Converted, res.Review)
	}

	// A Vault-encrypted file anywhere trips the no_log gate too, so it
	// comes after the cases that convert.
	writeFile(t, filepath.Join(dir, "vault.yml"), "$ANSIBLE_VAULT;1.1;AES256\n3132\n")
	if err := os.Symlink(filepath.Join(t.TempDir(), "a.yml"), filepath.Join(dir, "link.yml")); err != nil {
		t.Fatal(err)
	}
	// A linked directory that leads outside, as in Foothills' review.
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "v.yml"), "x: secret-outside\n")
	if err := os.Symlink(outside, filepath.Join(dir, "sub")); err != nil {
		t.Fatal(err)
	}
	for files, want := range map[string]string{
		"['{{ env }}.yml']": "a file named by a Jinja expression",
		"[[a.yml, b.yml]]":  "picks the first file that exists",
		"[missing.yml]":     "missing.yml, which can't be read",
		"[vault.yml]":       "encrypted with Ansible Vault",
		"[../a.yml]":        "outside the playbook's directory",
		"[link.yml]":        "through a link",
		"[sub/v.yml]":       "through a link",
		"[list.yml]":        "isn't a mapping of variables",
	} {
		res := convert("- hosts: all\n  vars: {x: vars, y: vars, z: vars}\n  vars_files: " + files + "\n" + task)
		if hcl := string(res.HCL); !strings.Contains(hcl, "# TODO(convert): Play") || !strings.Contains(hcl, "sets vars_files") || !strings.Contains(hcl, want) {
			t.Errorf("%s: want %q:\n%s", files, want, hcl)
		}
	}
}
