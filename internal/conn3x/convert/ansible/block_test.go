// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/afero"

	"github.com/opentofu/opentofu/internal/configs"
)

// A block's tasks become steps in its place, its rescue becomes rescue
// blocks watching them, and its always becomes always blocks.
func TestConvertBlockRescueAlways(t *testing.T) {
	res := convertString(t, `- hosts: web
  tasks:
    - name: config
      block:
        - name: write config
          lineinfile: {path: /etc/app.conf, line: "x", create: true}
        - block:
            - name: write extra
              lineinfile: {path: /etc/app.d/extra.conf, line: "y", create: true}
      rescue:
        - name: restore config
          command: cp /var/backups/app.conf /etc/app.conf
          args: { creates: /etc/app.conf }
      always:
        - name: mark done
          file: { path: /var/lib/app, state: directory }
`)
	hcl := string(res.HCL)
	for _, want := range []string{
		`step "write_config"`, `step "write_extra"`,
		`rescue "restore_config"`, `always "mark_done"`,
		`watches = [step.write_config, step.write_extra]`,
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("missing %s:\n%s", want, hcl)
		}
	}
	if res.Converted != 4 || len(res.Review) != 0 {
		t.Errorf("converted %d, review %v", res.Converted, res.Review)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.circuit.hcl"), res.HCL, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, diags := configs.NewParser(afero.NewOsFs()).LoadConfigDir(dir, nil); diags.HasErrors() {
		t.Errorf("the circuit doesn't load: %s\n%s", diags, hcl)
	}
}

func TestConvertBlockLeftForReview(t *testing.T) {
	const copyTask = "lineinfile: {path: /etc/app.conf, line: \"x\", create: true}"
	for want, tasks := range map[string]string{
		"sets when on a block with rescue or always": "    - when: x\n      block:\n        - " + copyTask + "\n      always:\n        - " + copyTask + "\n",
		"ansible_failed_task":                        "    - block:\n        - " + copyTask + "\n      rescue:\n        - debug: { msg: \"{{ ansible_failed_task.name }}\" }\n",
		"inside another block":                       "    - block:\n        - block:\n            - " + copyTask + "\n          rescue:\n            - " + copyTask + "\n      rescue:\n        - " + copyTask + "\n",
		"nothing for it to watch":                    "    - block:\n        - command: /bin/true\n      rescue:\n        - " + copyTask + "\n",
	} {
		res := convertString(t, "- hosts: web\n  tasks:\n"+tasks)
		var reasons []string
		for _, r := range res.Review {
			reasons = append(reasons, r.Reason)
		}
		if !strings.Contains(strings.Join(reasons, "\n"), want) {
			t.Errorf("%s: review %v\n%s", want, reasons, res.HCL)
		}
	}
}

// A block's when goes onto each task inside it, before the task's own, as
// ansible-core tests it; a block inside adds its when after the outer one.
func TestConvertBlockWhen(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "app_on: true\napp_b: false\napp_c: true\n",
		"tasks/main.yml": `- name: outer
  when: app_on
  block:
    - name: write a
      lineinfile: {path: /etc/a, line: "a", create: true}
    - name: write b
      lineinfile: {path: /etc/b, line: "b", create: true}
      when: app_b
    - name: inner
      when: [app_c, "not app_b"]
      block:
        - name: write c
          lineinfile: {path: /etc/c, line: "c", create: true}
`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.Files["main.circuit.hcl"])
	if res.Converted != 3 || len(res.Review) != 0 {
		t.Fatalf("converted %d, review %v\n%s", res.Converted, res.Review, hcl)
	}
	for _, want := range []string{
		"step \"write_a\" {\n    when = var.app_on\n",
		"step \"write_b\" {\n    when = var.app_on && var.app_b\n",
		"step \"write_c\" {\n    when = var.app_on && var.app_c && !var.app_b\n",
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("missing %q:\n%s", want, hcl)
		}
	}
}

// An import's when goes onto each task it imports, before the task's own,
// as a block's does: ansible-core gives the task's parent's when first and
// stops at the first false one, so a guard like "x is defined" stays first.
func TestConvertImportWhenFirst(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "app_on: true\napp_b: false\n",
		"tasks/main.yml":    "- import_tasks: inner.yml\n  when: app_on\n",
		"tasks/inner.yml": `- name: write b
  lineinfile: {path: /etc/b, line: "b", create: true}
  when: [app_b, "not app_on"]
`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.Files["main.circuit.hcl"])
	if want := "when = var.app_on && var.app_b && !var.app_on\n"; !strings.Contains(hcl, want) {
		t.Errorf("missing %q:\n%s", want, hcl)
	}
}
