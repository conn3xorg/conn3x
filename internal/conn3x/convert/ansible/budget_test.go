// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const overTasks = "brings what the tasks of the run hold to more than 10 tasks and loop items, or 300 bytes once their variables are filled in"

// lowBudget lowers the run's budget, a task's work and the largest source
// for a test.
func lowBudget(t *testing.T) {
	a, b, c, d := maxTasks, maxTaskBytes, maxSource, maxTaskWork
	t.Cleanup(func() { maxTasks, maxTaskBytes, maxSource, maxTaskWork = a, b, c, d })
	maxTasks, maxTaskBytes, maxSource, maxTaskWork = 10, 300, 250, 1000
	e := maxRunWork
	t.Cleanup(func() { maxRunWork = e })
	maxRunWork = 1500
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
// across the run, not one task. A loop's items count, but the values
// filled into their checks, which aren't kept, don't.
func TestTaskBudget(t *testing.T) {
	lowBudget(t)
	play := func(tasks string) string {
		return "- hosts: web\n  vars:\n    big: " + strings.Repeat("x", 100) + "\n  tasks:\n" + tasks
	}
	copies := func(n int) string {
		s := ""
		for i := range n {
			s += fmt.Sprintf("  - lineinfile:\n      line: x\n      path: \"/etc/{{ big }}/f%d\"\n      create: true\n", i)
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
		{"loop bytes", "  - lineinfile:\n      path: \"/etc/{{ big }}/{{ item }}\"\n      line: x\n    loop: [a, b, c, d]\n", true},
		{"loop count", "  - lineinfile:\n      path: \"/etc/{{ item }}\"\n      line: x\n    loop: [a, b, c, d, e, f, g, h, i, j]\n", false},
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

// The checks of one task's loop items may fill in at most maxTaskWork
// between them; past it, only that task goes to review.
func TestTaskWork(t *testing.T) {
	lowBudget(t)
	maxTaskWork = 250
	res := convertString(t, "- hosts: web\n  vars:\n    big: "+strings.Repeat("x", 100)+"\n  tasks:\n"+
		"  - lineinfile:\n      path: \"/etc/{{ big }}/{{ item }}\"\n      line: x\n    loop: [a, b, c]\n"+
		"  - package:\n      name: curl\n")
	if res.Converted != 1 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, `loops over "c", and for that item: its check, with those of the items before it, fills in more than 250 bytes`) {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
}

// The checks of all the run's loop items may fill in at most maxRunWork
// between them, each task under maxTaskWork; past it, the run goes to
// review whole.
func TestRunWork(t *testing.T) {
	lowBudget(t)
	maxTasks, maxTaskBytes = 100, 10000
	loop := "  - lineinfile:\n      path: \"/etc/{{ big }}/{{ item }}\"\n      line: x\n    loop: [a, b, c, d]\n"
	play := func(n int) string {
		return "- hosts: web\n  vars:\n    big: " + strings.Repeat("x", 100) + "\n  tasks:\n" + strings.Repeat(loop, n)
	}
	if res := convertString(t, play(3)); len(res.Review) != 0 {
		t.Fatalf("review %+v", res.Review)
	}
	res := convertString(t, play(4))
	if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "or what the checks of their loop items fill in to more than 1500 bytes") {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
}

// A set_fact goes to review when a role file it could be read in is too
// large to search, whether nothing else reads it, a task does, or its
// task has a when: the converter can't tell whether that file reads it.
func TestFactUnscanned(t *testing.T) {
	lowBudget(t)
	big := "# " + strings.Repeat("c", 250) + "\n"
	for name, tasks := range map[string]string{
		"unread": "- set_fact:\n    myfact: \"1\"\n- package:\n    name: curl\n",
		"read":   "- set_fact:\n    myfact: curl\n- package:\n    name: \"{{ myfact }}\"\n",
		"when":   "- set_fact:\n    myfact: \"1\"\n  when: ansible_os_family == \"Debian\"\n- package:\n    name: curl\n",
	} {
		for _, dir := range []string{"defaults", "templates"} {
			t.Run(name+" "+dir, func(t *testing.T) {
				res := convertFiles(t, map[string]string{"tasks/main.yml": tasks, dir + "/big.yml": big})
				want := "sets myfact, and " + dir + "/big.yml is larger than 0 MiB, so the converter can't tell whether it reads it"
				if dir == "defaults" {
					// The secret scan can't read it either, so every name,
					// the fact too, is withheld, and the fact stays (#2220).
					want = "uses the set_fact module"
				}
				if !strings.Contains(reasons(res), want) {
					t.Fatalf("review %+v", res.Review)
				}
			})
		}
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
		// A template's body is free text, so the variables it prints are
		// withheld, not filled in (#2220, the structural rule).
		{"template vars", map[string]string{"tasks/main.yml": tmpl(2), "templates/t.j2": "{{ big }}\n", "vars/main.yml": "big: " + strings.Repeat("v", 100) + "\n"}, true},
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

// A role file larger than maxSource isn't read for a search, and counts
// as naming what's searched for.
func TestMentionsTooBig(t *testing.T) {
	lowBudget(t)
	dir := writeRole(t, map[string]string{"vars/big.yml": strings.Repeat("y", 251), "vars/small.yml": "y\n"})
	c := &converter{dir: dir}
	word := regexp.MustCompile(`\bx\b`)
	if !c.mentions(filepath.Join(dir, "vars/big.yml"), "x", word) || c.mentions(filepath.Join(dir, "vars/small.yml"), "x", word) || len(c.scans[filepath.Join(dir, "vars/big.yml")].b) != 0 {
		t.Fatal("a file over maxSource was read, or didn't count as naming x")
	}
}
