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

// loads fails t unless res's circuit loads, lowering included.
func loads(t *testing.T, res Result) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.circuit.hcl"), res.HCL, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, diags := configs.NewParser(afero.NewOsFs()).LoadConfigDir(dir, nil); diags.HasErrors() {
		t.Errorf("the circuit doesn't load: %s\n%s", diags, res.HCL)
	}
}

// meta: flush_handlers becomes a flush, which runs the handlers notified
// above it there; other meta actions keep the generic reason.
func TestFlushHandlers(t *testing.T) {
	const (
		notify  = "    - lineinfile: {path: /etc/a, line: x, mode: '0644', create: true}\n      notify: h\n"
		handler = "  handlers:\n    - name: h\n      listen: topic\n      service: {name: app, state: restarted}\n"
	)
	for _, tc := range []struct{ name, meta, want, review string }{
		{"meta", "    - meta: flush_handlers\n", "flush \"flush\" {", ""},
		{"named", "    - name: Restart now\n      ansible.builtin.meta: flush_handlers\n", "flush \"restart_now\" {", ""},
		{"other meta", "    - meta: reset_connection\n", "", "uses the meta module, which has no Conn3x equivalent yet"},
		{"never", "    - meta: flush_handlers\n      tags: never\n", "", "tagged never"},
		{"run_once", "    - meta: flush_handlers\n      run_once: true\n", "", "with run_once"},
		{"play when", "    - meta: flush_handlers\n      when: x | bool\n", "", "a when the converter can't translate"},
		{"notifier for review", "    - mystery_module: {a: b}\n      notify: h\n    - meta: flush_handlers\n", "", "below a task that notifies a handler and stays for review"},
		// A notify of a listen topic converts, so the flush below it does too.
		{"listen topic", "    - lineinfile: {path: /etc/b, line: y, mode: '0644', create: true}\n      notify: topic\n    - meta: flush_handlers\n", "flush \"flush\" {", ""},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n"+notify+tc.meta+"    - lineinfile: {path: /etc/c, line: z, mode: '0644', create: true}\n"+handler)
		hcl := string(res.HCL)
		if tc.want != "" && !strings.Contains(hcl, tc.want) {
			t.Errorf("%s: missing %s:\n%s", tc.name, tc.want, hcl)
		}
		var reasons []string
		for _, r := range res.Review {
			reasons = append(reasons, r.Reason)
		}
		if got := strings.Join(reasons, "\n"); tc.review == "" && got != "" || tc.review != "" && !strings.Contains(got, tc.review) {
			t.Errorf("%s: review %q, want %q", tc.name, got, tc.review)
		}
		if tc.review == "" {
			loads(t, res)
		}
	}
}

// A role's flush keeps a when the converter reads, as the flush's when.
func TestFlushHandlersWhenInRole(t *testing.T) {
	dir := t.TempDir()
	for path, body := range map[string]string{
		"defaults/main.yml": "app_restart: true\n",
		"handlers/main.yml": "- name: restart app\n  service: {name: app, state: restarted}\n",
		"tasks/main.yml":    "- lineinfile: {path: /etc/a, line: x, mode: '0644', create: true}\n  notify: restart app\n- meta: flush_handlers\n  when: app_restart | bool\n- lineinfile: {path: /etc/b, line: y, mode: '0644', create: true}\n",
	} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(path)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, path), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.Files["main.circuit.hcl"])
	if !strings.Contains(hcl, "flush \"flush\" {\n    when = var.app_restart\n") || len(res.Review) != 0 {
		t.Errorf("review %+v:\n%s", res.Review, hcl)
	}
}
