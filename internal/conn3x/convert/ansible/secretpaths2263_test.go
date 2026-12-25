// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"strings"
	"testing"
)

// No secret reaches the output through a role another role's tasks or
// handlers run, defaults_from, a play's include_vars, another play of the
// same playbook, or a role's include_vars of a file outside vars/ (#2263).
// Each case but the controls fails on eb5c255, before #2261.
func TestSecretPaths2263(t *testing.T) {
	// The play writes code inline, unless it's withheld.
	pl := "- hosts: all\n  vars: {code: ZZS1}\n  tasks:\n    - name: f\n      file: {path: \"/opt/{{ code }}\", state: directory}\n"
	plain := func(v string) string {
		return "- name: f\n  file: {path: \"/opt/{{ " + v + " }}\", state: directory}\n"
	}
	harm := "- name: d\n  file: {path: /tmp/x, state: absent}\n"
	// web reads code under no_log, or ties it to a secret with no no_log
	// anywhere, which would withhold every value on its own.
	web := map[bool]string{false: "- name: register\n  no_log: true\n  command: \"register {{ code }}\"\n",
		true: "- name: d\n  file: {path: /tmp/x, state: absent}\n  vars: {db_password: \"{{ code }}\"}\n"}
	tie := web[true]
	for _, tied := range []bool{false, true} {
		// out runs web as more says, file by file.
		runsWeb := func(more ...string) map[string]string {
			f := map[string]string{"site.yml": pl + "  roles: [out]\n", "roles/web/tasks/main.yml": web[tied]}
			for i := 0; i+1 < len(more); i += 2 {
				f["roles/out/"+more[i]] = more[i+1]
			}
			return f
		}
		inc := "- include_role: {name: web}\n"
		for name, files := range map[string]map[string]string{
			"include_role":  runsWeb("tasks/main.yml", inc),
			"import_role":   runsWeb("tasks/main.yml", "- import_role: {name: web}\n"),
			"block":         runsWeb("tasks/main.yml", "- block:\n    - include_role: {name: web}\n"),
			"include_tasks": runsWeb("tasks/main.yml", "- include_tasks: more.yml\n", "tasks/more.yml", inc),
			"import_tasks":  runsWeb("tasks/main.yml", "- import_tasks: more.yml\n", "tasks/more.yml", inc),
			"handler": runsWeb("tasks/main.yml", "- name: n\n  file: {path: /tmp/x, state: touch}\n  notify: h\n",
				"handlers/main.yml", "- name: h\n  include_role: {name: web}\n"),
			"tasks_from":   runsWeb("tasks/main.yml", "- include_role: {name: web2, tasks_from: alt}\n", "../web2/tasks/main.yml", harm, "../web2/tasks/alt.yml", web[tied]),
			"two deep":     runsWeb("tasks/main.yml", "- include_role: {name: mid}\n", "../mid/tasks/main.yml", "- import_role: {name: web}\n"),
			"apply":        runsWeb("tasks/main.yml", "- include_role:\n    name: web\n    apply: {tags: [x]}\n"),
			"Jinja name":   runsWeb("tasks/main.yml", "- include_role: {name: \"{{ which }}\"}\n"),
			"play handler": {"site.yml": pl + "      notify: h\n  handlers:\n    - name: h\n      include_role: {name: web}\n", "roles/web/tasks/main.yml": web[tied]},
			"cross-play set_fact": {"site.yml": "- hosts: all\n  vars: {code2: ZZS1}\n  tasks:\n    - set_fact: {code: \"{{ code2 }}\"}\n" +
				"    - name: f\n      file: {path: \"/opt/{{ code2 }}\", state: directory}\n- hosts: all\n  roles: [web]\n", "roles/web/tasks/main.yml": web[tied]},
			"cross-play import_playbook": {"site.yml": "- hosts: all\n  vars: {code2: ZZS1}\n  tasks:\n    - set_fact: {code: \"{{ code2 }}\"}\n" +
				"    - name: f\n      file: {path: \"/opt/{{ code2 }}\", state: directory}\n- import_playbook: p2.yml\n",
				"p2.yml": "- hosts: all\n  roles: [web]\n", "roles/web/tasks/main.yml": web[tied]},
		} {
			if tied {
				name += ", tied"
			}
			t.Run(name, func(t *testing.T) { playLeaks2263(t, files, "") })
		}
	}
	// A secret read in a file a play or role loads, with no no_log.
	for name, files := range map[string]map[string]string{
		"no_log include_role": {"site.yml": pl + "  roles: [out]\n",
			"roles/out/tasks/main.yml": "- include_role: {name: plain}\n  no_log: true\n", "roles/plain/tasks/main.yml": plain("code")},
		"defaults_from":              {"site.yml": pl + "    - include_role: {name: tf, defaults_from: alt}\n", "roles/tf/defaults/alt.yml": "db_password: \"{{ code }}\"\n", "roles/tf/tasks/main.yml": harm},
		"defaults_from Jinja":        {"site.yml": pl + "    - include_role: {name: tf, defaults_from: \"{{ x }}\"}\n", "roles/tf/defaults/alt.yml": "db_password: \"{{ code }}\"\n", "roles/tf/tasks/main.yml": harm},
		"defaults_from nested":       {"site.yml": pl + "  roles: [out]\n", "roles/out/tasks/main.yml": "- include_role: {name: tf, defaults_from: alt}\n", "roles/tf/defaults/alt.yml": "db_password: \"{{ code }}\"\n", "roles/tf/tasks/main.yml": harm},
		"vars_from":                  {"site.yml": pl + "    - include_role: {name: tf, vars_from: alt}\n", "roles/tf/vars/alt.yml": "db_password: \"{{ code }}\"\n", "roles/tf/tasks/main.yml": harm},
		"handlers_from":              {"site.yml": pl + "    - include_role: {name: tf, handlers_from: alt}\n", "roles/tf/handlers/alt.yml": "- name: h\n" + strings.TrimPrefix(tie, "- name: d\n"), "roles/tf/tasks/main.yml": harm},
		"Jinja role vars":            {"site.yml": pl + "    - include_role: {name: \"{{ which }}\"}\n", "roles/web/vars/main.yml": "db_password: \"{{ code }}\"\n", "roles/web/tasks/main.yml": harm},
		"play include_vars beside":   {"site.yml": pl + "    - include_vars: s.yml\n", "s.yml": "db_password: \"{{ code }}\"\n"},
		"play include_vars vars/":    {"site.yml": pl + "    - include_vars: s.yml\n", "vars/s.yml": "db_password: \"{{ code }}\"\n"},
		"play include_vars file:":    {"site.yml": pl + "    - include_vars: {file: s.yml}\n", "s.yml": "db_password: \"{{ code }}\"\n"},
		"play include_vars free":     {"site.yml": pl + "    - include_vars: file=s.yml\n", "s.yml": "db_password: \"{{ code }}\"\n"},
		"play include_vars dir":      {"site.yml": pl + "    - include_vars: {dir: extra}\n", "extra/s.yml": "db_password: \"{{ code }}\"\n"},
		"play include_vars subdir":   {"site.yml": pl + "    - include_vars: sub/s.yml\n", "sub/s.yml": "db_password: \"{{ code }}\"\n"},
		"play include_vars Jinja":    {"site.yml": pl + "    - include_vars: \"{{ ansible_os_family }}.yml\"\n", "Debian.yml": "db_password: \"{{ code }}\"\n"},
		"play include_vars anywhere": {"site.yml": pl + "    - include_vars: \"{{ x }}\"\n", "zz/a.yml": "db_password: \"{{ code }}\"\n"},
		"play include_vars included": {"site.yml": pl + "    - include_tasks: t/a.yml\n", "t/a.yml": "- include_vars: s.yml\n", "t/s.yml": "db_password: \"{{ code }}\"\n"},
		"cross-play include_vars": {"site.yml": "- hosts: all\n  vars: {base: ZZS1}\n  tasks:\n    - name: f\n      file: {path: \"/opt/{{ base }}\", state: directory}\n" +
			"- hosts: all\n  tasks:\n    - include_vars: s.yml\n", "s.yml": "db_password: \"{{ base }}\"\n"},
		"role include_vars tasks/":   {"site.yml": pl + "  roles: [out]\n", "roles/out/tasks/main.yml": "- include_vars: s.yml\n", "roles/out/tasks/s.yml": "db_password: \"{{ code }}\"\n"},
		"role include_vars top":      {"site.yml": pl + "  roles: [out]\n", "roles/out/tasks/main.yml": "- include_vars: s.yml\n", "roles/out/s.yml": "db_password: \"{{ code }}\"\n"},
		"role include_vars Jinja":    {"site.yml": pl + "  roles: [out]\n", "roles/out/tasks/main.yml": "- include_vars: \"{{ ansible_os_family }}.yml\"\n", "roles/out/Debian.yml": "db_password: \"{{ code }}\"\n"},
		"role include_vars anywhere": {"site.yml": pl + "  roles: [out]\n", "roles/out/tasks/main.yml": "- include_vars: \"{{ x }}\"\n", "zz/a.yml": "db_password: \"{{ code }}\"\n"},
	} {
		t.Run(name, func(t *testing.T) { playLeaks2263(t, files, "") })
	}
	// The inventory sets base; one play reads it plainly, the next under
	// no_log.
	t.Run("cross-play inventory", func(t *testing.T) {
		playLeaks2263(t, map[string]string{"site.yml": "- hosts: all\n  tasks:\n    - name: f\n      file: {path: \"/opt/{{ base }}\", state: directory}\n" +
			"- hosts: all\n  tasks:\n    - name: register\n      no_log: true\n      command: \"register {{ base }}\"\n"}, "all:\n  hosts: {h1: {}}\n  vars: {base: ZZS1}\n")
	})
	// A converted role, its defaults read by what it loads.
	seed := "seed: ZZS1\n"
	for name, files := range map[string]map[string]string{
		"include_vars tasks/": {"defaults/main.yml": seed, "tasks/s.yml": "db_password: \"{{ seed }}\"\n", "tasks/main.yml": "- include_vars: s.yml\n" + plain("seed")},
		"include_vars top":    {"defaults/main.yml": seed, "s.yml": "db_password: \"{{ seed }}\"\n", "tasks/main.yml": "- include_vars: s.yml\n" + plain("seed")},
		"include_vars files/": {"defaults/main.yml": seed, "files/s.yml": "db_password: \"{{ seed }}\"\n", "tasks/main.yml": "- include_vars: ../files/s.yml\n" + plain("seed")},
		"include_vars Jinja": {"defaults/main.yml": seed, "Debian.yml": "db_password: \"{{ seed }}\"\n",
			"tasks/main.yml": "- include_vars: \"{{ ansible_os_family }}.yml\"\n" + plain("seed")},
		"include_vars anywhere": {"defaults/main.yml": seed, "meta/a.yml": "db_password: \"{{ seed }}\"\n", "tasks/main.yml": "- include_vars: \"{{ x }}\"\n" + plain("seed")},
		"defaults_from own": {"defaults/main.yml": seed, "defaults/alt.yml": "db_password: \"{{ seed }}\"\n", "tasks/inner.yml": harm,
			"tasks/main.yml": "- include_role: {name: role, tasks_from: inner, defaults_from: alt}\n" + plain("seed")},
		"runs a sibling": {"defaults/main.yml": seed, "tasks/main.yml": "- include_role: {name: web}\n" + plain("seed"),
			"../web/tasks/main.yml": strings.ReplaceAll(tie, "code", "seed")},
		"runs a Jinja name": {"defaults/main.yml": seed, "tasks/main.yml": "- include_role: {name: \"{{ w }}\"}\n" + plain("seed"),
			"../web/tasks/main.yml": strings.ReplaceAll(tie, "code", "seed")},
		"sibling defaults_from": {"defaults/main.yml": seed, "tasks/main.yml": "- include_role: {name: web, defaults_from: alt}\n" + plain("seed"),
			"../web/tasks/main.yml": harm, "../web/defaults/alt.yml": "db_password: \"{{ seed }}\"\n"},
	} {
		t.Run("converted role "+name, func(t *testing.T) { roleLeaks(t, files) })
	}
	// The harness sees a leak: with nothing secret, code is written.
	t.Run("control", func(t *testing.T) {
		res, err := ConvertWith(filepath.Join(writeRole(t, map[string]string{"site.yml": pl + "  roles: [out]\n",
			"roles/out/tasks/main.yml": "- include_role: {name: web}\n", "roles/web/tasks/main.yml": harm}), "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(res.HCL), "/opt/ZZS1") {
			t.Errorf("code wasn't written, so the cases above prove nothing:\n%s", res.HCL)
		}
	})
}

// playLeaks2263 converts site.yml in files, with inv as its inventory if
// not empty, and fails t if the secret ZZS reaches the result.
func playLeaks2263(t *testing.T, files map[string]string, inv string) {
	t.Helper()
	dir := writeRole(t, files)
	opts := Options{Roles: true}
	if inv != "" {
		writeFile(t, filepath.Join(dir, "hosts.yml"), inv)
		i, err := ReadInventory(filepath.Join(dir, "hosts.yml"))
		if err != nil {
			t.Fatal(err)
		}
		opts.Inventory = i
	}
	res, err := ConvertWith(filepath.Join(dir, "site.yml"), opts)
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, res, "ZZS")
}
