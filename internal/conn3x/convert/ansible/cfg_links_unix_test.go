// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package ansible

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The playbook's own ansible.cfg is read through the repo's root: one
// linked out of the repo counts as one that can't be read, so both gates
// trip, and the output is the same whatever is outside (#2551).
func TestCfgLinkedOut(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // no ~/.ansible.cfg of the machine's
	const site = "- hosts: all\n  vars: {v: plain}\n  tasks:\n    - copy: {dest: /a, content: \"{{ v }}\", mode: '0644'}\n"
	var got []string
	// Outside: a sentinel that sets no_log and an inventory, an empty
	// file, nothing.
	for _, with := range []string{"sentinel", "empty", "missing"} {
		dir, out := writeRole(t, map[string]string{"site.yml": site}), t.TempDir()
		switch with {
		case "sentinel":
			writeFile(t, filepath.Join(out, "ansible.cfg"), "[defaults]\nno_log = True\ninventory = hosts\n")
		case "empty":
			writeFile(t, filepath.Join(out, "ansible.cfg"), "")
		}
		if err := os.Symlink(filepath.Join(out, "ansible.cfg"), filepath.Join(dir, "ansible.cfg")); err != nil {
			t.Skip(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !cfgNoLog(root, dir) || !cfgNamesInventory(root, dir) {
			t.Errorf("outside %s: cfgNoLog %v, cfgNamesInventory %v, want both true for a link out", with, cfgNoLog(root, dir), cfgNamesInventory(root, dir))
		}
		root.Close()
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{})
		s := fmt.Sprintln("error:", err) + string(res.HCL) + fmt.Sprintln(res.Converted, res.Review, res.Notes)
		got = append(got, strings.NewReplacer(out, "OUT", filepath.Base(dir), "ROLE").Replace(s))
	}
	for i, g := range got[1:] {
		if g != got[0] {
			t.Errorf("the output depends on what's outside:\nsentinel:\n%s\n%d:\n%s", got[0], i+1, g)
		}
	}

	// The control: the repo's own, not a link, that sets neither.
	dir := writeRole(t, map[string]string{"site.yml": site, "ansible.cfg": "[defaults]\nforks = 5\n"})
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if cfgNoLog(root, dir) || cfgNamesInventory(root, dir) {
		t.Errorf("a plain ansible.cfg: cfgNoLog %v, cfgNamesInventory %v, want both false", cfgNoLog(root, dir), cfgNamesInventory(root, dir))
	}
}
