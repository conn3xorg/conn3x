// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A role's shell task with become_user becomes a command step with user,
// which really runs as that user, with the task's environment: the file it
// writes is the user's, and says so.
func TestConvertRoleBecomeUser(t *testing.T) {
	role := t.TempDir()
	for name, src := range map[string]string{
		"defaults/main.yml": "app_user: app\n",
		"tasks/main.yml": `- name: Add the app user.
  user:
    name: "{{ app_user }}"
- name: Record who runs it.
  shell: echo "$(id -un) $GREETING" > /tmp/who creates=/tmp/who
  environment:
    GREETING: hi
  become: true
  become_user: "{{ app_user }}"
`,
	} {
		p := filepath.Join(role, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, image := range []string{"debian13", "rocky10"} {
		t.Run(image, func(t *testing.T) {
			h := startHost(t, image)
			w := newWorkdir(t, "convert_become_user")
			if out, code := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-become-user"); code != 0 || !strings.Contains(out, "Converted all 2 tasks.") {
				t.Fatalf("convert exited %d:\n%s", code, out)
			}
			w.write(struct{ Port, Key, KnownHosts string }{h.port, h.keyFile, h.knownHosts})
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := h.exec("", "cat", "/tmp/who"); got != "app hi\n" {
				t.Fatalf("/tmp/who is %q; want the app user and its environment", got)
			}
			if got := h.exec("", "stat", "-c", "%U", "/tmp/who"); got != "app\n" {
				t.Fatalf("/tmp/who is owned by %q, want app", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply:\n%s", out)
			}
		})
	}
}
