// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A circuit converted with -pillar reads host data through
// provider::conn3x::hostdata, so init and validate pass on it only when it
// names conn3x in required_providers.
func TestConvertSaltPillarValidates(t *testing.T) {
	pil, err := filepath.Abs("../../internal/conn3x/convert/salt/testdata/pillar")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	if code := runConvertSalt(filepath.Join(pil, "states"), "", filepath.Join(pil, "roster"), filepath.Join(pil, "pillar"), filepath.Join(dir, "main.tf"), &out, &errOut); code != 0 {
		t.Fatalf("convert exited %d: %s", code, errOut.String())
	}
	validates(t, dir)
}

// A playbook's role whose default is a secret, left out of the role's
// circuit, passes init, validate and plan: the root declares a variable
// for it, sensitive only where the role's is, and passes it to the module
// call, and no file holds the secret (#2190). So does a secret the role's
// vars/ sets, or the play's vars or a role parameter pass (#2191), or a
// no_log task's that a later when reads (#2194).
func TestConvertRoleSecretDefaultValidates(t *testing.T) {
	line := func(v string) string {
		return "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ " + v + " }}\"}\n"
	}
	roles := "- hosts: all\n  roles:\n    - role: web\n"
	for name, tc := range map[string]struct {
		files map[string]string
		vars  string // the tfvars plan gets, besides the hosts and login
		want  []string
		not   []string // what main.tf mustn't hold
	}{
		"simple": {
			files: map[string]string{"site.yml": roles, "roles/web/defaults/main.yml": "db_password: hunter2\n", "roles/web/tasks/main.yml": line("db_password")},
			vars:  `web_db_password = "x"`,
			want:  []string{"db_password = var.web_db_password"},
		},
		"when": {
			files: map[string]string{"site.yml": roles, "roles/web/defaults/main.yml": "db_password: hunter2\n",
				"roles/web/tasks/main.yml": "- name: l\n  lineinfile: {path: /etc/x, line: a}\n  when: db_password != ''\n"},
			vars: `web_db_password = "x"`,
		},
		"loop": {
			files: map[string]string{"site.yml": roles, "roles/web/defaults/main.yml": "app_tokens: [hunter2, hunter3]\n",
				"roles/web/tasks/main.yml": "- name: gone\n  file: {path: \"/tmp/{{ item }}\", state: absent}\n  loop: \"{{ app_tokens }}\"\n"},
			vars: `web_app_tokens = ["a"]`,
		},
		"loop over maps": {
			files: map[string]string{"site.yml": roles, "roles/web/defaults/main.yml": "app_users:\n  - {name: app, password: hunter2}\n",
				"roles/web/tasks/main.yml": "- name: users\n  user: {name: \"{{ item.name }}\"}\n  loop: \"{{ app_users }}\"\n"},
			vars: `web_app_users = [{ name = "a", password = "x" }]`,
		},
		"no_log": {
			files: map[string]string{"site.yml": roles, "roles/web/defaults/main.yml": "rhsm_key: hunter2\n",
				"roles/web/tasks/main.yml": "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ rhsm_key }}\", org_id: '1'}\n"},
			vars: `web_rhsm_key = "x"`,
			want: []string{"sensitive   = true"},
		},
		// A when on a later task reads it at plan time, where for_each
		// refuses a sensitive value, so the no_log task stays (#2194).
		"no_log and a later when": {
			files: map[string]string{"site.yml": roles, "roles/web/defaults/main.yml": "rhsm_key: hunter2\n",
				"roles/web/tasks/main.yml": "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ rhsm_key }}\", org_id: '1'}\n" +
					"- name: l\n  lineinfile: {path: /etc/x, line: a}\n  when: rhsm_key != ''\n"},
			vars: `web_rhsm_key = "x"`,
			want: []string{"TODO(convert)"},
		},
		"Jinja parameter": {
			files: map[string]string{"site.yml": "- hosts: all\n  vars:\n    pw: zz\n  roles:\n    - {role: web, db_password: \"{{ pw }}\"}\n",
				"roles/web/defaults/main.yml": "db_password: hunter2\n", "roles/web/tasks/main.yml": line("db_password")},
			vars: `web_db_password = "x"`,
			want: []string{"db_password = var.web_db_password", "TODO(convert)"},
		},
		"role vars": {
			files: map[string]string{"site.yml": roles, "roles/web/vars/main.yml": "db_password: hunter2\n", "roles/web/tasks/main.yml": line("db_password")},
			vars:  `web_db_password = "x"`,
			want:  []string{"db_password = var.web_db_password"},
		},
		"play vars": {
			files: map[string]string{"site.yml": "- hosts: all\n  vars: {db_password: hunter2}\n  roles: [web]\n",
				"roles/web/defaults/main.yml": "db_password: \"\"\n", "roles/web/tasks/main.yml": line("db_password")},
			vars: `web_db_password = "x"`,
			want: []string{"db_password = var.web_db_password"},
		},
		"role parameter": {
			files: map[string]string{"site.yml": "- hosts: all\n  roles:\n    - {role: web, db_password: hunter2}\n",
				"roles/web/defaults/main.yml": "db_password: \"\"\n", "roles/web/tasks/main.yml": line("db_password") + "  when: db_password != ''\n"},
			vars: `web_db_password = "x"`,
			want: []string{"db_password = var.web_db_password"},
		},
		"no_log role parameter": {
			files: map[string]string{"site.yml": "- hosts: all\n  roles:\n    - {role: web, rhsm_key: hunter2}\n", "roles/web/defaults/main.yml": "rhsm_key: \"\"\n",
				"roles/web/tasks/main.yml": "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ rhsm_key }}\", org_id: '1'}\n"},
			vars: `web_rhsm_key = "x"`,
			want: []string{"rhsm_key = var.web_rhsm_key", "sensitive   = true"},
		},
		"two calls": {
			files: map[string]string{"site.yml": "- hosts: all\n  roles:\n    - {role: web, db_password: hunter2}\n    - {role: web, db_password: hunter3}\n",
				"roles/web/defaults/main.yml": "db_password: \"\"\n", "roles/web/meta/main.yml": "allow_duplicates: true\n", "roles/web/tasks/main.yml": line("db_password")},
			vars: "web_db_password = \"x\"\nweb_2_db_password = \"y\"",
			want: []string{"db_password = var.web_db_password", "db_password = var.web_2_db_password"},
		},
		"two plays": {
			files: map[string]string{"site.yml": "- hosts: all\n  vars: {db_password: hunter2}\n  roles: [web]\n- hosts: all\n  vars: {db_password: hunter3}\n  roles: [web]\n",
				"roles/web/defaults/main.yml": "db_password: \"\"\n", "roles/web/tasks/main.yml": line("db_password")},
			vars: "web_db_password = \"x\"\nweb_2_db_password = \"y\"",
			want: []string{"db_password = var.web_db_password", "db_password = var.web_2_db_password"},
		},
		"same value twice": {
			files: map[string]string{"site.yml": "- hosts: all\n  vars: {db_password: hunter2}\n  roles: [web]\n- hosts: all\n  roles:\n    - {role: web, db_password: hunter2}\n",
				"roles/web/defaults/main.yml": "db_password: \"\"\n", "roles/web/tasks/main.yml": line("db_password")},
			vars: `web_db_password = "x"`,
			want: []string{"db_password = var.web_db_password"},
			not:  []string{"var.web_2_db_password"},
		},
		"root name taken": {
			files: map[string]string{"site.yml": "- hosts: all\n  roles:\n    - role: ssh\n", "roles/ssh/defaults/main.yml": "user: hunter2\n",
				"roles/ssh/tasks/main.yml": "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ user }}\", org_id: '1'}\n"},
			vars: `ssh__user = "x"`,
			want: []string{"user = var.ssh__user", "sensitive   = true"},
		},
		"names collide": {
			files: map[string]string{"site.yml": "- hosts: all\n  roles:\n    - role: web\n    - role: web_db\n",
				"roles/web/defaults/main.yml": "db_password: hunter2\n", "roles/web/tasks/main.yml": line("db_password"),
				"roles/web_db/defaults/main.yml": "password: hunter3\n", "roles/web_db/tasks/main.yml": line("password")},
			vars: "web_db_password = \"x\"\nweb_db__password = \"y\"",
			want: []string{"db_password = var.web_db_password", "password = var.web_db__password"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for p, src := range tc.files {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, p), []byte(src), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			out := filepath.Join(dir, "out")
			var convOut, stderr bytes.Buffer
			if code := runConvert(filepath.Join(dir, "site.yml"), "", filepath.Join(out, "main.tf"), false, &convOut, &stderr); code != 0 && code != 3 { // 3: something needs review
				t.Fatalf("convert exited %d: %s", code, stderr.String())
			}
			main, err := os.ReadFile(filepath.Join(out, "main.tf"))
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range tc.want {
				if !strings.Contains(string(main), w) {
					t.Errorf("missing %q:\n%s", w, main)
				}
			}
			for _, w := range tc.not {
				if strings.Contains(string(main), w) {
					t.Errorf("holds %q:\n%s", w, main)
				}
			}
			if !slices.Contains(tc.want, "sensitive   = true") && strings.Contains(string(main), "sensitive") {
				t.Errorf("a root variable is sensitive where the role's isn't:\n%s", main)
			}
			if err := filepath.WalkDir(out, func(p string, d os.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				b, err := os.ReadFile(p)
				if err == nil && (bytes.Contains(b, []byte("hunter2")) || bytes.Contains(b, []byte("hunter3"))) {
					t.Errorf("%s holds the secret:\n%s", p, b)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			validates(t, out)
			vars := "all_hosts = { web1 = \"203.0.113.10\" }\nssh_user = \"root\"\nssh_private_key_file = \"id\"\n" + tc.vars + "\n"
			if err := os.WriteFile(filepath.Join(out, "test.auto.tfvars"), []byte(vars), 0o644); err != nil {
				t.Fatal(err)
			}
			var got strings.Builder
			stdout = &got
			os.Args = []string{"conn3x", "plan", "-no-color", "-input=false"}
			commands = nil
			legacyOut := unitStdout(t)
			if code := realMain(); code != 0 {
				t.Fatalf("conn3x plan exited %d:\n%s%s", code, got.String(), legacyOut())
			}
		})
	}
}

// validates runs conn3x init and validate in dir.
func validates(t *testing.T, dir string) {
	t.Helper()
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	t.Setenv("TF_IN_AUTOMATION", "1")
	t.Setenv("CHECKPOINT_DISABLE", "1")
	t.Setenv("TF_CLI_CONFIG_FILE", "")
	var got strings.Builder
	oldOut, oldArgs, oldCommands := stdout, os.Args, commands
	stdout = &got
	t.Cleanup(func() { stdout, os.Args, commands = oldOut, oldArgs, oldCommands })
	for _, cmd := range []string{"init", "validate"} {
		os.Args = []string{"conn3x", cmd, "-no-color"}
		commands = nil
		legacyOut := unitStdout(t)
		if code := realMain(); code != 0 {
			t.Fatalf("conn3x %s exited %d:\n%s%s", cmd, code, got.String(), legacyOut())
		}
	}
}

// A chef-repo's nodes, converted with host data and a node address to
// set, and run lists, one reading data bags, pass init and validate.
func TestConvertChefRepoValidates(t *testing.T) {
	repo, err := filepath.Abs("../../internal/conn3x/convert/chef/testdata")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"", filepath.Join(repo, "nodes")}, {"role[outer]", ""}, {"recipe[bags]", ""}} {
		dir := t.TempDir()
		var out, errOut bytes.Buffer
		if code := runConvertChefRepo(repo, "", c[0], c[1], "prod", "", filepath.Join(dir, "main.tf"), &out, &errOut); code != 0 {
			t.Fatalf("convert exited %d: %s", code, errOut.String())
		}
		validates(t, dir)
	}
}

// A converted Chef recipe passes init and validate, with steps or with
// none.
func TestConvertChefValidates(t *testing.T) {
	books, err := filepath.Abs("../../internal/conn3x/convert/chef/testdata/cookbooks")
	if err != nil {
		t.Fatal(err)
	}
	// lib has a library, so no recipe converts and the circuit has no steps.
	lib := filepath.Join(t.TempDir(), "lib")
	for p, src := range map[string]string{"metadata.rb": "name 'lib'\n", "recipes/default.rb": "package 'git'\n", "libraries/x.rb": "x\n"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(lib, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(lib, p), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The checkout cookbook leaves one resource for review, and exits 3.
	for _, c := range []struct{ book, recipe string }{
		{filepath.Join(books, "web"), ""}, {filepath.Join(books, "order"), ""}, {lib, ""}, {filepath.Join(books, "cron"), ""},
		{filepath.Join(books, "repos"), "repos::apt"}, {filepath.Join(books, "repos"), "repos::yum"}, {filepath.Join(books, "checkout"), ""},
		// attrs has a conn3x_host data source and steps with a when.
		{filepath.Join(books, "attrs"), ""},
	} {
		book := c.book
		dir := t.TempDir()
		var out, errOut bytes.Buffer
		if code := runConvertChef(book, c.recipe, "", filepath.Join(dir, "main.tf"), &out, &errOut); code != 0 && (book != lib && !strings.HasSuffix(book, "checkout") || code != 3) {
			t.Fatalf("convert exited %d: %s", code, errOut.String())
		}
		validates(t, dir)
	}
}
