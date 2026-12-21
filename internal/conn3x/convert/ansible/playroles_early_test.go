// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Ansible runs a role's handlers at the end of the roles and tasks, and a
// role's circuit runs them at its own end. A role call is refused where
// that's earlier than Ansible: before a step that follows in the same
// section, with no flush between. Every role here is web, as hx without
// web's closing flush_handlers, as nx with no notify at all, or one with a
// meta/ dependency on hx.
func TestConvertPlayRolesEarlyHandlers(t *testing.T) {
	const (
		step    = "    - lineinfile: {path: /etc/b, line: y, mode: '0644', create: true}\n"
		notify  = "    - lineinfile: {path: /etc/a, line: x, mode: '0644', create: true}\n      notify: h\n"
		handler = "  handlers:\n    - name: h\n      service: {name: app, state: restarted}\n"
		after   = "add meta: flush_handlers after it"
		above   = "add meta: flush_handlers above this call"
	)
	for _, tc := range []struct{ name, play, want string }{
		{"a step after the role", "  roles: [hx]\n  tasks:\n" + step, after},
		{"a later role with steps", "  roles: [hx, nx]\n", after},
		{"a looped call", "  tasks:\n    - include_role: {name: hx}\n      loop: [1, 2]\n", after},
		{"a dependency's handlers before the role", "  roles: [app]\n", after},
		{"tasks that notify before a call", "  tasks:\n" + notify + "    - include_role: {name: nx}\n", above},
		{"only a debug after", "  roles: [hx]\n  tasks:\n    - debug: {msg: hi}\n", ""},
		{"a flush after the role", "  roles: [hx]\n  tasks:\n    - meta: flush_handlers\n" + step, ""},
		{"a flush with when after the role", "  roles: [hx]\n  tasks:\n    - meta: flush_handlers\n      when: x\n" + step, after},
		{"post_tasks after", "  roles: [hx]\n  post_tasks:\n" + step, ""},
		{"the role flushes itself", "  roles: [web]\n  tasks:\n" + step, ""},
		{"a role with no notify", "  roles: [nx]\n  tasks:\n" + step, ""},
		{"pre_tasks notify before a call", "  pre_tasks:\n" + notify + "  tasks:\n    - include_role: {name: nx}\n", ""},
		{"a flush between the notify and the call", "  tasks:\n" + notify + "    - meta: flush_handlers\n    - include_role: {name: nx}\n", ""},
		{"the last role", "  tasks:\n" + step + "    - include_role: {name: hx}\n", ""},
	} {
		res := convertEarly(t, "- hosts: all\n"+tc.play+handler)
		var reasons []string
		for _, r := range res.Review {
			reasons = append(reasons, r.Reason)
		}
		got := strings.Join(reasons, "\n")
		switch {
		case tc.want == "" && len(res.Review) != 0:
			t.Errorf("%s: review %q\n%s", tc.name, got, res.HCL)
		case tc.want != "" && !strings.Contains(got, tc.want):
			t.Errorf("%s: review %q, want %q\n%s", tc.name, got, tc.want, res.HCL)
		}
		loads(t, Result{HCL: res.HCL})
	}
}

// A refused call in an imported file is reported there, where it's
// written, though the file is read again each time the play splits.
func TestConvertPlayRolesEarlyHandlersInImports(t *testing.T) {
	res := convertEarly(t, "- hosts: all\n  tasks:\n    - import_tasks: more.yml\n    - lineinfile: {path: /etc/b, line: y, mode: '0644', create: true}\n",
		"more.yml", "- lineinfile: {path: /etc/a, line: x, mode: '0644', create: true}\n- include_role: {name: hx}\n")
	if len(res.Review) != 1 || res.Review[0].File != "more.yml" || res.Review[0].Line != 2 || !strings.Contains(res.Review[0].Reason, "flush_handlers after it") {
		t.Errorf("review: %+v\n%s", res.Review, res.HCL)
	}
	if strings.Contains(string(res.HCL), "module ") {
		t.Errorf("hx is still called:\n%s", res.HCL)
	}
}

// convertEarly converts play with -out beside the roles hx, nx, web and
// app described on TestConvertPlayRolesEarlyHandlers, and any more files,
// given as name, content pairs.
func convertEarly(t *testing.T, play string, more ...string) Result {
	t.Helper()
	dir := t.TempDir()
	web := filepath.Join("testdata", "playroles", "roles", "web")
	src, err := os.ReadFile(filepath.Join(web, "tasks", "main.yml"))
	if err != nil {
		t.Fatal(err)
	}
	tasks, _, ok := strings.Cut(string(src), "- name: Restart now\n")
	if !ok {
		t.Fatal("web's tasks don't end in a flush")
	}
	files := map[string]string{
		"roles/hx/tasks/main.yml":  tasks,
		"roles/nx/tasks/main.yml":  strings.ReplaceAll(tasks, "  notify: Restart nginx\n", ""),
		"roles/app/tasks/main.yml": strings.ReplaceAll(tasks, "  notify: Restart nginx\n", ""),
		"roles/app/meta/main.yml":  "dependencies: [hx]\n",
		"p.yml":                    play,
	}
	for i := 0; i+1 < len(more); i += 2 {
		files[more[i]] = more[i+1]
	}
	for _, name := range []string{"web", "hx", "nx", "app"} {
		if err := os.CopyFS(filepath.Join(dir, "roles", name), os.DirFS(web)); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ConvertWith(filepath.Join(dir, "p.yml"), Options{Roles: true})
	if err != nil {
		t.Fatal(err)
	}
	return res
}
