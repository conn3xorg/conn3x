// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package ansible

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The last looks that followed a link out of the repo now go through its
// root: a role's tasks/ and meta/argument_specs.yml, the play's
// group_vars, a task file, a module's src, a vars_files entry, an
// import_playbook or import_tasks, an include_vars name. A link out goes
// to review, and the output is the same whatever is outside (#2549).
func TestLastLooksFollowNoLinkOut(t *testing.T) {
	const task = "- name: Make the directory.\n  file:\n    path: /tmp/a\n    state: directory\n    mode: \"0755\"\n"
	const knownHosts = "- known_hosts: {name: gh.example, key: 'gh.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'}\n"
	for name, tc := range map[string]struct {
		files   map[string]string
		role    bool   // convert the repo as a role, not site.yml
		link    string // made a link to the outside directory, or to target in it
		target  string
		outside map[string]string // the sentinel files
		want    string
	}{
		"tasks/ linked out": {map[string]string{"defaults/main.yml": "x: 1\n"}, true,
			"tasks", "", map[string]string{"main.yml": task}, "tasks/ is a link out"},
		"meta/argument_specs.yml linked out": {map[string]string{"tasks/main.yml": task, "meta/main.yml": "galaxy_info: {}\n"}, true,
			"meta/argument_specs.yml", "argument_specs.yml", map[string]string{"argument_specs.yml": "argument_specs: {}\n"}, "may check the role's arguments"},
		"group_vars linked out": {map[string]string{"site.yml": "- hosts: all\n  become: true\n  tasks:\n    " + strings.ReplaceAll(knownHosts, "\n", "\n    ")}, false,
			"group_vars", "", map[string]string{"all.yml": "y: 1\n"}, ""},
		"a task file's directory linked out": {map[string]string{"tasks/main.yml": "- include_tasks: sub/x.yml\n" + task}, true,
			"tasks/sub", "", map[string]string{"x.yml": task}, ""},
		"import_tasks through a linked directory": {map[string]string{"tasks/main.yml": "- import_tasks: sub/x.yml\n" + task}, true,
			"tasks/sub", "", map[string]string{"x.yml": task}, "can't be read"},
		"copy src through a linked directory": {map[string]string{"tasks/main.yml": "- copy: {src: sub/a.txt, dest: /a, mode: '0644'}\n" + task}, true,
			"files/sub", "", map[string]string{"a.txt": "x\n"}, "follows no link out"},
		"vars_files through a linked directory": {map[string]string{"site.yml": "- hosts: all\n  vars_files: [sub/v.yml]\n  tasks:\n    - copy: {dest: /a, content: \"{{ v }}\", mode: '0644'}\n"}, false,
			"sub", "", map[string]string{"v.yml": "v: canary\n"}, "follows no link out"},
		"vars_files beside a linked vars/": {map[string]string{"v.yml": "v: 1\n", "site.yml": "- hosts: all\n  vars_files: [v.yml]\n  tasks:\n    - copy: {dest: /a, content: \"{{ v }}\", mode: '0644'}\n"}, false,
			"vars", "", map[string]string{"v.yml": "v: canary\n"}, "follows no link out"},
		"import_playbook through a linked directory": {map[string]string{"site.yml": "- import_playbook: sub/p.yml\n"}, false,
			"sub", "", map[string]string{"p.yml": "- hosts: all\n  tasks:\n    - copy: {dest: /canary, content: x, mode: '0644'}\n"}, "follows no link out"},
		"include_vars through a linked vars/ directory": {map[string]string{"tasks/main.yml": "- include_vars: sub/x.yml\n- copy: {dest: /a, content: \"{{ s }}\", mode: '0644'}\n", "defaults/main.yml": "s: plain\n"}, true,
			"vars/sub", "", map[string]string{"x.yml": "s: canary\n"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			// Outside: the sentinel files, an empty directory, nothing.
			for _, with := range []string{"sentinel", "empty", "missing"} {
				dir, out := writeRole(t, tc.files), t.TempDir()
				switch with {
				case "sentinel":
					for f, src := range tc.outside {
						writeFile(t, filepath.Join(out, f), src)
					}
				case "missing":
					if err := os.Remove(out); err != nil {
						t.Fatal(err)
					}
				}
				link := filepath.Join(dir, filepath.FromSlash(tc.link))
				if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(out, tc.target), link); err != nil {
					t.Skip(err)
				}
				var res Result
				var err error
				if tc.role {
					res, err = ConvertRole(dir)
				} else {
					res, err = ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
				}
				s := fmt.Sprintln("error:", err)
				for _, p := range slices.Sorted(maps.Keys(res.Files)) {
					s += p + ":\n" + string(res.Files[p])
				}
				s += string(res.HCL) + fmt.Sprintln(res.Converted, res.Review, res.Notes)
				s = strings.NewReplacer(out, "OUT", filepath.Base(dir), "ROLE").Replace(s) // each TempDir has its own name
				if strings.Contains(s, "canary") {
					t.Errorf("outside %s: read the file outside:\n%s", with, s)
				}
				if !strings.Contains(s, tc.want) {
					t.Errorf("outside %s: output lacks %q:\n%s", with, tc.want, s)
				}
				got = append(got, s)
			}
			for _, g := range got[1:] {
				if a, b := strings.Split(got[0], "\n"), strings.Split(g, "\n"); !reflect.DeepEqual(a, b) {
					i := 0
					for i < min(len(a), len(b)) && a[i] == b[i] {
						i++
					}
					t.Errorf("the output depends on what's outside, from line %d:\nsentinel: %s\nother:    %s", i+1, strings.Join(a[i:min(i+3, len(a))], "\n"), strings.Join(b[i:min(i+3, len(b))], "\n"))
				}
			}
		})
	}
}

// A role's vars/ or handlers/ linked to another directory in the repo is
// named as the link, not as a main.yml that may not be there, with or
// without one in the directory it links to (#2549).
func TestLinkedRoleDirNamedAsLink(t *testing.T) {
	const task = "- name: Make the directory.\n  file:\n    path: /tmp/a\n    state: directory\n    mode: \"0755\"\n"
	for _, sub := range []string{"vars", "handlers"} {
		t.Run(sub, func(t *testing.T) {
			var got []string
			for _, with := range []bool{true, false} {
				files := map[string]string{"site.yml": "- hosts: all\n  roles: [a]\n", "roles/a/tasks/main.yml": task, "roles/b/tasks/main.yml": task}
				if with {
					files["roles/b/"+sub+"/main.yml"] = "x: 2\n"
				} else {
					files["roles/b/"+sub+"/other.yml"] = "x: 2\n"
				}
				dir := writeRole(t, files)
				if err := os.Symlink("../b/"+sub, filepath.Join(dir, "roles/a", sub)); err != nil {
					t.Skip(err)
				}
				res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
				if err != nil {
					t.Fatal(err)
				}
				var review []string
				for _, i := range res.Review {
					if i.Task == sub {
						review = append(review, i.File+": "+i.Reason)
					}
				}
				s := strings.Join(review, "\n")
				if want := sub + "/ is a link out of the role's directory"; !strings.Contains(s, want) || strings.Contains(s, sub+"/main.yml") {
					t.Errorf("main=%v: review %q, want %q and no %s/main.yml", with, s, want, sub)
				}
				got = append(got, s)
			}
			if got[0] != got[1] {
				t.Errorf("the note depends on what the link leads to:\nwith:    %s\nwithout: %s", got[0], got[1])
			}
		})
	}
}
