// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Text that isn't Unicode NFC is refused: OpenTofu composes every string,
// so e followed by U+0301 would reach the host as U+00E9, where Ansible
// writes it as given (#1550). Composed text converts as before.
func TestNotNFCIsRefused(t *testing.T) {
	const decomposed, composed = "cafe\u0301", "caf\u00e9"
	role := func() map[string]string {
		return map[string]string{
			"defaults/main.yml": "word: plain\n",
			"templates/t.j2":    "{{ word }}\n",
			"tasks/main.yml":    "- name: t\n  template: {src: t.j2, dest: /tmp/t, mode: \"0644\"}\n",
		}
	}
	for name, tc := range map[string]struct{ file, text string }{
		"default":        {"defaults/main.yml", "word: " + decomposed + "\n"},
		"copy content":   {"tasks/main.yml", "- name: c\n  copy: {content: \"" + decomposed + "\\n\", dest: /tmp/c, mode: \"0644\"}\n"},
		"lineinfile":     {"tasks/main.yml", "- name: l\n  lineinfile: {path: /tmp/l, line: " + decomposed + ", create: true, mode: \"0644\"}\n"},
		"command":        {"tasks/main.yml", "- name: e\n  command: echo " + decomposed + "\n"},
		"template text":  {"templates/t.j2", decomposed + " {{ word }}\n"},
		"key":            {"defaults/main.yml", decomposed + ": x\nword: y\n"},
		"composed value": {"defaults/main.yml", "word: " + composed + "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			files := role()
			files[tc.file] = tc.text
			res, err := ConvertRole(writeRole(t, files))
			if err != nil {
				t.Fatal(err)
			}
			hcl := string(res.Files["main.circuit.hcl"])
			// A refused file is a TODO with the reason, and nothing converts.
			refused := res.Converted == 0 && strings.Contains(hcl, "isn't in Unicode NFC")
			if want := strings.Contains(tc.text, decomposed); refused != want || !want && res.Converted != 1 {
				t.Fatalf("converted %d, want refused %v:\n%s", res.Converted, want, hcl)
			}
		})
	}
}

func TestNotNFCInAPlaybookOrInventoryIsRefused(t *testing.T) {
	dir := t.TempDir()
	play := filepath.Join(dir, "play.yml")
	if err := os.WriteFile(play, []byte("- hosts: all\n  tasks:\n    - copy: {content: \"cafe\u0301\", dest: /etc/motd}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Convert(play); err == nil || !strings.Contains(err.Error(), "line 3 has text that isn't in Unicode NFC") {
		t.Errorf("playbook: %v", err)
	}
	ini := filepath.Join(dir, "hosts.ini")
	if err := os.WriteFile(ini, []byte("web1 motd=cafe\u0301\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInventory(ini); err == nil || !strings.Contains(err.Error(), "Unicode NFC") {
		t.Errorf("INI inventory: %v", err)
	}
}

// A file a step reads with file() is composed by OpenTofu too, so a role
// file that isn't NFC is refused where copy or patch would read it.
func TestNotNFCFileIsRefused(t *testing.T) {
	for name, tc := range map[string]struct{ task, file, text string }{
		"copy src":     {"- name: c\n  copy: {src: d.txt, dest: /tmp/d, mode: \"0644\"}\n", "files/d.txt", "cafe\u0301\n"},
		"patch src":    {"- name: p\n  patch: {src: d.patch, dest: /tmp/d}\n", "files/d.patch", "--- a\n+++ b\n@@ -1 +1 @@\n-x\n+cafe\u0301\n"},
		"composed src": {"- name: c\n  copy: {src: d.txt, dest: /tmp/d, mode: \"0644\"}\n", "files/d.txt", "caf\u00e9\n"},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{"tasks/main.yml": tc.task, tc.file: tc.text}))
			if err != nil {
				t.Fatal(err)
			}
			refused := strings.Contains(reasons(res), "isn't in Unicode NFC")
			if want := strings.Contains(tc.text, "e\u0301"); refused != want {
				t.Fatalf("refused %v, want %v:\n%s", refused, want, reasons(res))
			}
		})
	}
}
