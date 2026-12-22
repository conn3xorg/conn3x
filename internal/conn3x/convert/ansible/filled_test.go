// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// filledIn runs filledAnywhere on a tree of files and how long it took.
func filledIn(t *testing.T, files map[string]string) (bool, time.Duration) {
	t.Helper()
	dir := t.TempDir()
	for p, src := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	start := time.Now()
	tripped, _ := filledAnywhere(root)
	return tripped, time.Since(start)
}

// An ordinary repository of 50 roles, with loops over maps and defaults,
// is checked quickly and doesn't trip; one whose vars fan an anchor out
// to many names trips, fast, on the budget (#2220 rescan 50). The bounds
// are loose, for a slow CI machine.
func TestFilledAnywhereBounded(t *testing.T) {
	files := map[string]string{}
	var roles strings.Builder
	roles.WriteString("- hosts: web\n  roles:\n")
	for r := range 50 {
		fmt.Fprintf(&roles, "    - role: svc%d\n", r)
		files[fmt.Sprintf("roles/svc%d/defaults/main.yml", r)] = fmt.Sprintf("svc%d_conf_dir: /etc/svc%d\nsvc%d_name: svc%d\n", r, r, r, r)
		var tasks strings.Builder
		for g := range 12 {
			fmt.Fprintf(&tasks, "- name: dirs %d\n  file: {path: \"{{ item.path }}\", owner: \"{{ item.owner }}\", state: directory}\n  loop:\n", g)
			for i := range 4 {
				fmt.Fprintf(&tasks, "    - {name: \"dir-%d-%d-%d\", path: \"/srv/svc%d/data%d%d\", owner: \"svc%d\"}\n", r, g, i, r, g, i, r)
			}
			fmt.Fprintf(&tasks, "- name: conf %d\n  template: {src: svc.conf.j2, dest: \"{{ svc%d_conf_dir }}/{{ svc%d_name }}-%d.conf\"}\n", g, r, r, g)
		}
		files[fmt.Sprintf("roles/svc%d/tasks/main.yml", r)] = tasks.String()
	}
	files["site.yml"] = roles.String()
	if tripped, took := filledIn(t, files); tripped || took > 20*time.Second {
		t.Errorf("50 roles: tripped %v in %v", tripped, took)
	}

	var fan strings.Builder
	fan.WriteString("b: &b [")
	for i := range 2000 {
		fmt.Fprintf(&fan, "\"v-%d:x\", ", i)
	}
	fan.WriteString("]\n")
	for i := range 2000 {
		fmt.Fprintf(&fan, "k%d: *b\n", i)
	}
	if tripped, took := filledIn(t, map[string]string{"vars/main.yml": fan.String(), "tasks/main.yml": "- shell: \"echo {{ k1 }}\"\n"}); !tripped || took > 20*time.Second {
		t.Errorf("alias fan-out: tripped %v in %v", tripped, took)
	}

	// Many values in many spans, and in one span of a long text, are
	// read in bounded time (#2220 rescan 51's n2 and n1).
	var spans, many strings.Builder
	spans.WriteString("- hosts: web\n  vars:\n    y:\n")
	for i := range 1000 {
		fmt.Fprintf(&spans, "      - \"a-%d\"\n", i)
	}
	many.WriteString(spans.String())
	spans.WriteString("  tasks:\n    - shell: \"" + strings.Repeat("{{ y }} ", 2000) + "\"\n")
	many.WriteString("  tasks:\n    - shell: \"" + strings.Repeat("x", 1<<20) + " {{ y }}\"\n")
	for name, src := range map[string]string{"spans": spans.String(), "long text": many.String()} {
		if _, took := filledIn(t, map[string]string{"site.yml": src}); took > 20*time.Second {
			t.Errorf("%s: took %v", name, took)
		}
	}

	// Many steps share one scan of the play's vars: a 1 MiB var and 1,000
	// tasks convert in bounded time (rescan 52's m1_steps).
	var steps strings.Builder
	steps.WriteString("- hosts: web\n  gather_facts: false\n  vars:\n    big: \"" + strings.Repeat("x", 1<<20) + "\"\n  tasks:\n")
	for i := range 1000 {
		fmt.Fprintf(&steps, "    - file: {path: \"/srv/{{ a%d }}\", state: directory}\n", i)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "site.yml"), []byte(steps.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{}); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 60*time.Second {
		t.Errorf("1,000 steps over a 1 MiB var: took %v", took)
	}

	// A chain of vars that keeps growing past the rounds trips (rescan
	// 50's c_pv), as one cut short could hide the last link's value.
	var chain strings.Builder
	chain.WriteString("- hosts: web\n  vars:\n    v0: \"admin:x\"\n")
	for i := 1; i <= 40; i++ {
		fmt.Fprintf(&chain, "    v%d: \"{{ v%d }}\"\n", i, i-1)
	}
	chain.WriteString("  tasks:\n    - shell: \"lftp {{ v40 }}@h\"\n")
	if tripped, _ := filledIn(t, map[string]string{"site.yml": chain.String()}); !tripped {
		t.Error("a 40-deep chain didn't trip")
	}
}
