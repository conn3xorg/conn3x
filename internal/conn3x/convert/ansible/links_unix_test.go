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

// A role or playbook from someone else can't read a file outside its own
// directory into the circuit through a link, to the file or to a
// directory on its way, by any route the converter reads files by; a link
// that stays inside is followed.
func TestLinksOutOfTree(t *testing.T) {
	const secret = "hunter2-outside"
	outside := map[string]string{
		"vars.yml":                      "web_pkg: " + secret + "\n",
		"tasks.yml":                     "- copy: { dest: /" + secret + ", content: x }\n- set_fact: { f: " + secret + " }\n",
		"dir/main.yml":                  "web_pkg: " + secret + "\n",
		"dir/" + secret + ".yml":        "a: b\n",
		"role/tasks/main.yml":           "- copy: { dest: /" + secret + ", content: x }\n",
		"role/defaults/main.yml":        "web_pkg: " + secret + "\n",
		"role/files/" + secret:          secret,
		"role/templates/a.conf.j2":      secret,
		"role/vars/Debian.yml":          "web_pkg: " + secret + "\n",
		"role/handlers/main.yml":        "",
		"role/meta/main.yml":            "",
		"role/tasks/" + secret + ".yml": "- debug: { msg: x }\n",
	}
	const pkg = "- package: { name: \"{{ web_pkg }}\" }\n"
	for name, tc := range map[string]struct {
		role  map[string]string // a role, else a playbook with Options.Roles
		links map[string]string // link in the tree: its target, relative, or under out/ outside
		want  string            // in the result; empty when refused
	}{
		"role vars/main.yml": {
			role:  map[string]string{"tasks/main.yml": pkg},
			links: map[string]string{"vars/main.yml": "out/vars.yml"},
		},
		"role defaults directory": {
			role:  map[string]string{"tasks/main.yml": pkg},
			links: map[string]string{"defaults": "out/dir"},
		},
		"role tasks/main.yml": {
			role:  map[string]string{"defaults/main.yml": ""},
			links: map[string]string{"tasks/main.yml": "out/tasks.yml"},
		},
		"import_tasks": {
			role:  map[string]string{"tasks/main.yml": "- import_tasks: x.yml\n"},
			links: map[string]string{"tasks/x.yml": "out/tasks.yml"},
		},
		"another tasks file, read for set_fact": {
			role:  map[string]string{"tasks/main.yml": "- copy: { dest: /a, content: \"{{ f }}\" }\n"},
			links: map[string]string{"tasks/other.yml": "out/tasks.yml"},
		},
		"include_vars by family": {
			role:  map[string]string{"tasks/main.yml": "- include_vars: \"{{ ansible_os_family }}.yml\"\n" + pkg, "vars/RedHat.yml": "web_pkg: httpd\n"},
			links: map[string]string{"vars/Debian.yml": "out/vars.yml"},
		},
		"playbook import_tasks": {
			role:  nil,
			links: map[string]string{"x.yml": "out/tasks.yml"},
		},
		"playbook role directory": {
			role:  nil,
			links: map[string]string{"roles/web": "out/role"},
		},
		// The walk of defaults/ for the secret scan follows no link, so
		// every name is withheld, the linked value too (#2220).
		"role defaults linked inside": {
			role:  map[string]string{"tasks/main.yml": pkg, "shared/main.yml": "web_pkg: inside-value\n"},
			links: map[string]string{"defaults": "shared"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			files := tc.role
			if files == nil {
				files = map[string]string{"play.yml": "- hosts: all\n  roles: [web]\n  tasks:\n    - import_tasks: x.yml\n", "roles/web/tasks/main.yml": "- debug: { msg: x }\n"}
			}
			dir := writeRole(t, files)
			out := writeRole(t, outside)
			for link, target := range tc.links {
				// os.Root follows only a relative link, as Chef's converter does.
				if rest, ok := strings.CutPrefix(target, "out/"); ok {
					target = filepath.Join(out, rest)
				}
				p := filepath.Join(dir, link)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.RemoveAll(p); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, p); err != nil {
					t.Fatal(err)
				}
			}
			var res Result
			var err error
			if tc.role != nil {
				res, err = ConvertRole(dir)
			} else {
				res, err = ConvertWith(filepath.Join(dir, "play.yml"), Options{Roles: true})
			}
			all := fmt.Sprint(err, string(res.HCL), res.Review, res.Notes)
			for p, b := range res.Files {
				all += p + string(b)
			}
			switch {
			case strings.Contains(all, secret):
				t.Errorf("a file outside the tree is in the result:\n%s", all)
			case tc.want != "" && !strings.Contains(all, tc.want):
				t.Errorf("%q isn't in the result, want the link followed:\n%s", tc.want, all)
			}
		})
	}
}

// Each doas play checks for a link out of the tree on its own, so a
// second play reading the same linked group_vars stays in review too.
func TestDoasLinkOutEveryPlay(t *testing.T) {
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "all.yml"), []byte("ansible_become_method: sudo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const play = "- hosts: all\n  become: true\n  become_method: doas\n  tasks:\n    - copy: {dest: /tmp/t, content: x}\n"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "p.yml"), []byte(play+play), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(out, filepath.Join(dir, "group_vars")); err != nil {
		t.Fatal(err)
	}
	res, err := Convert(filepath.Join(dir, "p.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res.HCL), `"doas"`) || strings.Count(fmt.Sprint(res.Review), "links out of the directory") != 2 {
		t.Errorf("review %v\n%s", res.Review, res.HCL)
	}
}

// A play's include_tasks file that links out of the tree, or sits out of
// it, isn't read for what it sets, so every play var is withheld (#2220).
func TestPlayIncludeOutsideTies(t *testing.T) {
	out := t.TempDir()
	if err := os.WriteFile(filepath.Join(out, "a.yml"), []byte("- set_fact: {db_password: \"{{ code }}\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, inc := range map[string]string{"link": "a.yml", "absolute": filepath.Join(out, "a.yml")} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, map[string]string{"site.yml": "- hosts: all\n  vars: {code: ZZS1}\n  tasks:\n    - include_tasks: " + inc + "\n" +
				"    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ code }}\"}\n"})
			if err := os.Symlink(filepath.Join(out, "a.yml"), filepath.Join(dir, "a.yml")); err != nil {
				t.Fatal(err)
			}
			res, err := Convert(filepath.Join(dir, "site.yml"))
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// An include_vars file or dir that's a link, or that sits out of the role,
// withholds every name, as does a link under a dir the walk reads (#2220).
func TestIncludeVarsLinksTie(t *testing.T) {
	out := t.TempDir()
	if err := os.MkdirAll(filepath.Join(out, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(out, "b.yml"), "db_password: \"{{ seed }}\"\n")
	writeFile(t, filepath.Join(out, "d", "b.yml"), "db_password: \"{{ seed }}\"\n")
	for name, tc := range map[string][3]string{
		"abs literal":   {"- include_vars: " + filepath.Join(out, "b.yml") + "\n", "", ""},
		"file link out": {"- include_vars: \"{{ ansible_os_family }}.yml\"\n", "vars/Debian.yml", filepath.Join(out, "b.yml")},
		"dir link":      {"- include_vars: {dir: conf.d}\n", "vars/conf.d", filepath.Join(out, "d")},
		"dir link in":   {"- include_vars: {dir: conf.d}\n", "vars/conf.d", "../files/d"},
		"link under":    {"- include_vars: \"{{ ansible_os_family }}.yml\"\n", "vars/x.d", filepath.Join(out, "d")},
		"abs dir":       {"- include_vars: {dir: " + filepath.Join(out, "d") + "}\n", "", ""},
		"item abs":      {"- include_vars: \"{{ item }}\"\n  loop: [" + filepath.Join(out, "b.yml") + "]\n", "", ""},
		"literal link":  {"- include_vars: b.yml\n", "vars/b.yml", "../files/d/b.yml"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, map[string]string{"role/defaults/main.yml": "seed: ZZS1\n",
				"role/tasks/main.yml": tc[0] + "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ seed }}\"}\n",
				"role/files/d/b.yml":  "db_password: \"{{ seed }}\"\n"})
			if tc[1] != "" {
				p := filepath.Join(dir, "role", tc[1])
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(tc[2], p); err != nil {
					t.Fatal(err)
				}
			}
			res, err := ConvertRole(filepath.Join(dir, "role"))
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// A link anywhere in a role that uses include_vars withholds every name:
// the tree walk can't read past it (#2220 rescan).
func TestVarsTreeLinks(t *testing.T) {
	b := "db_password: \"{{ seed }}\"\n"
	out := t.TempDir()
	for _, d := range []string{"d", "x"} {
		if err := os.MkdirAll(filepath.Join(out, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(out, "d", "Debian.yml"), b)
	writeFile(t, filepath.Join(out, "x", "b.yml"), b)
	writeFile(t, filepath.Join(out, "b.yml"), b)
	iv := func(task string, extra ...string) map[string]string {
		m := map[string]string{"role/defaults/main.yml": "seed: ZZS1\n", "role/tasks/main.yml": task + secretLine("seed")}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}
	fam := "- include_vars: \"{{ ansible_os_family }}.yml\"\n"
	for name, tc := range map[string]struct{ files, links map[string]string }{
		"vars is a link":        {iv(fam), map[string]string{"role/vars": filepath.Join(out, "d")}},
		"tasks/vars is a link":  {iv(fam), map[string]string{"role/tasks/vars": filepath.Join(out, "d")}},
		"files is a link":       {iv(fam), map[string]string{"role/files": filepath.Join(out, "d")}},
		"root file link":        {iv(fam), map[string]string{"role/Debian.yml": filepath.Join(out, "b.yml")}},
		"vars sub link in role": {iv(fam, "role/files/d/Debian.yml", b), map[string]string{"role/vars/os": "../files/d"}},
		"literal via link dir":  {iv("- include_vars: os/Debian.yml\n", "role/files/d/Debian.yml", b), map[string]string{"role/vars/os": "../files/d"}},
		"literal link out dir":  {iv("- include_vars: os/Debian.yml\n"), map[string]string{"role/vars/os": filepath.Join(out, "d")}},
		"glob via link dir":     {iv("- include_vars: \"{{ item }}\"\n  with_fileglob: [\"os/*.yml\"]\n"), map[string]string{"role/files/os": filepath.Join(out, "d")}},
		"dir under a link":      {iv("- include_vars: {dir: os/x}\n"), map[string]string{"role/vars/os": out}},
		"handlers is a link":    {iv(fam), map[string]string{"role/handlers": filepath.Join(out, "d")}},
	} {
		t.Run(name, func(t *testing.T) { treeLeaks(t, tc.files, tc.links) })
	}
}

// A linked vars/main or defaults/main, a directory or a file, withholds
// every name, in a play and under -role (#2220 rescan 5).
func TestMainVarsLinks(t *testing.T) {
	nl := "- name: r\n  no_log: true\n  command: \"register {{ x }}\"\n"
	t.Run("vars/main dir", func(t *testing.T) {
		treeLeaks(t, map[string]string{"role/defaults/main.yml": "seed: ZZS1\n", "role/tasks/main.yml": nl + secretLine("seed"),
			"role/files/d/b.yml": "x: \"{{ seed }}\"\n"}, map[string]string{"role/vars/main": "../files/d"})
	})
	t.Run("defaults/main dir", func(t *testing.T) {
		treeLeaks(t, map[string]string{"role/vars/main.yml": "seed: ZZS1\n", "role/tasks/main.yml": nl + secretLine("seed"),
			"role/files/d/b.yml": "x: \"{{ seed }}\"\n"}, map[string]string{"role/defaults/main": "../files/d"})
	})
	t.Run("defaults/main.yml file", func(t *testing.T) {
		treeLeaks(t, map[string]string{"role/tasks/main.yml": secretLine("seed"), "role/files/m.yml": "seed: ZZS1\ndb_password: \"{{ seed }}\"\n"},
			map[string]string{"role/defaults/main.yml": "../files/m.yml"})
	})
	t.Run("play vars/main dir", func(t *testing.T) {
		dir := writeRole(t, map[string]string{"site.yml": "- hosts: all\n  roles: [c, a]\n", "roles/c/defaults/main.yml": "seed: ZZS1\n",
			"roles/c/tasks/main.yml": secretLine("seed"), "roles/a/tasks/main.yml": nl, "roles/a/files/d/b.yml": "x: \"{{ seed }}\"\n"})
		if err := os.Symlink("../files/d", filepath.Join(dir, "roles/a/vars/main")); err != nil {
			if err := os.MkdirAll(filepath.Join(dir, "roles/a/vars"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../files/d", filepath.Join(dir, "roles/a/vars/main")); err != nil {
				t.Fatal(err)
			}
		}
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, "ZZS")
	})
}
