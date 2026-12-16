// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

const overTasks = "brings what the tasks of the run hold to more than 10 tasks and loop items, or 300 bytes once their variables are filled in"

// lowBudget lowers the run's budget and the largest source for a test.
func lowBudget(t *testing.T) {
	a, b, c := maxTasks, maxTaskBytes, maxSource
	t.Cleanup(func() { maxTasks, maxTaskBytes, maxSource = a, b, c })
	maxTasks, maxTaskBytes, maxSource = 10, 300, 250
}

// spentWhole checks res is the run left for review whole, by the budget.
func spentWhole(t *testing.T, res Result, hcl []byte) {
	t.Helper()
	if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, overTasks) || strings.Contains(string(hcl), "step ") {
		t.Fatalf("converted %d, review %+v\n%s", res.Converted, res.Review, hcl)
	}
}

// TestTaskBudget bounds what the tasks of a playbook's run hold: how many
// tasks and loop items, and the bytes of the variables filled into them,
// across the run, not one task.
func TestTaskBudget(t *testing.T) {
	lowBudget(t)
	play := func(tasks string) string {
		return "- hosts: web\n  vars:\n    big: " + strings.Repeat("x", 100) + "\n  tasks:\n" + tasks
	}
	copies := func(n int) string {
		s := ""
		for i := range n {
			s += fmt.Sprintf("  - copy:\n      content: \"{{ big }}\"\n      dest: /etc/f%d\n", i)
		}
		return s
	}
	for _, c := range []struct {
		name, tasks string
		ok          bool
	}{
		{"under", copies(2), true},
		{"bytes", copies(4), false},
		{"count", strings.Repeat("  - package:\n      name: curl\n", 11), false},
		{"loop items", "  - lineinfile:\n      path: \"/etc/{{ item }}\"\n      line: \"{{ big }}\"\n    loop: [a, b, c, d]\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := convertString(t, play(c.tasks))
			if c.ok {
				if len(res.Review) != 0 {
					t.Fatalf("review %+v", res.Review)
				}
				return
			}
			spentWhole(t, res, res.HCL)
		})
	}
}

// TestRoleBudget bounds the same for a role: each source read once a
// name, each template again for each task that renders it, and the
// variables a template prints, with a source past maxSource left unread.
func TestRoleBudget(t *testing.T) {
	lowBudget(t)
	tmpl := func(n int) string {
		s := ""
		for i := range n {
			s += fmt.Sprintf("- template:\n    src: t.j2\n    dest: /etc/t%d\n", i)
		}
		return s
	}
	cp := func(names ...string) string {
		s := ""
		for i, n := range names {
			s += fmt.Sprintf("- copy:\n    src: %s\n    dest: /etc/c%d\n", n, i)
		}
		return s
	}
	text, small := strings.Repeat("t", 79)+"\n", strings.Repeat("f", 120)
	for _, c := range []struct {
		name  string
		files map[string]string
		ok    bool
	}{
		{"template under", map[string]string{"tasks/main.yml": tmpl(2), "templates/t.j2": text}, true},
		{"template per task", map[string]string{"tasks/main.yml": tmpl(4), "templates/t.j2": text}, false},
		{"template vars", map[string]string{"tasks/main.yml": tmpl(4), "templates/t.j2": "{{ big }}\n", "vars/main.yml": "big: " + strings.Repeat("v", 100) + "\n"}, false},
		{"copy once", map[string]string{"tasks/main.yml": cp("a.txt", "a.txt", "a.txt"), "files/a.txt": small}, true},
		{"copy names", map[string]string{"tasks/main.yml": cp("a.txt", "b.txt", "c.txt"), "files/a.txt": small, "files/b.txt": small, "files/c.txt": small}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := convertFiles(t, c.files)
			if c.ok {
				if len(res.Review) != 0 || res.Converted == 0 {
					t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
				}
				return
			}
			spentWhole(t, res, res.Files["main.circuit.hcl"])
		})
	}
	t.Run("too large", func(t *testing.T) {
		res := convertFiles(t, map[string]string{"tasks/main.yml": cp("a.txt"), "files/a.txt": strings.Repeat("f", 251)})
		if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "files/a.txt can't be read: it's larger than") {
			t.Fatalf("review %+v", res.Review)
		}
	})
}

// A role a playbook runs spends from the playbook's budget, and past it
// the playbook's whole run goes to review.
func TestRoleCallBudget(t *testing.T) {
	lowBudget(t)
	dir := writeRole(t, map[string]string{
		"play.yml":                  "- hosts: web\n  tasks:\n  - package:\n      name: curl\n  roles:\n  - r\n",
		"roles/r/tasks/main.yml":    strings.Repeat("- package:\n    name: curl\n", 10),
		"roles/r/defaults/main.yml": "x: 1\n",
	})
	res, err := ConvertWith(filepath.Join(dir, "play.yml"), Options{Roles: true})
	if err != nil {
		t.Fatal(err)
	}
	spentWhole(t, res, res.HCL)
	if len(res.Files) != 0 {
		t.Fatalf("files %v", res.Files)
	}
}

// Once the run is over its budget, no source is read.
func TestSourceSpent(t *testing.T) {
	c := &converter{dir: t.TempDir(), spent: &spend{full: true}}
	if _, err := c.source(filepath.Join(c.dir, "missing")); !errors.Is(err, errSpent) {
		t.Fatalf("got %v", err)
	}
}
