// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// leaks fails t for each file, review reason or note res holds secret in.
func leaks(t *testing.T, res Result, secret string) {
	t.Helper()
	if strings.Contains(string(res.HCL), secret) {
		t.Errorf("main.tf holds the secret:\n%s", res.HCL)
	}
	for f, b := range res.Files {
		if strings.Contains(string(b), secret) {
			t.Errorf("%s holds the secret:\n%s", f, b)
		}
	}
	for _, i := range append(res.Review, res.Notes...) {
		if strings.Contains(i.Reason, secret) || strings.Contains(i.Task, secret) {
			t.Errorf("an issue holds the secret: %+v", i)
		}
	}
	// What convert prints on stderr; stdout is the HCL.
	var out bytes.Buffer
	convert.Report(res.Result, &out, len(res.Files) > 0)
	if strings.Contains(out.String(), secret) {
		t.Errorf("the report holds the secret:\n%s", out.String())
	}
}

// No secret a role's vars/, a default reached through another, an anchor
// or a no_log task's map holds is written out, nor quoted in a review
// reason (#2191).
func TestRoleSecretVars(t *testing.T) {
	line := func(v string) string {
		return "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ " + v + " }}\"}\n"
	}
	for name, files := range map[string]map[string]string{
		"vars/main":                      {"vars/main.yml": "db_password: ZZS1\n", "tasks/main.yml": line("db_password")},
		"vars/main over a plain default": {"defaults/main.yml": "db_password: \"\"\n", "vars/main.yml": "db_password: ZZS1\n", "tasks/main.yml": line("db_password")},
		"vars/main no_log": {"vars/main.yml": "rhsm_code: ZZS1\n",
			"tasks/main.yml": "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ rhsm_code }}\", org_id: '1'}\n"},
		"through another default": {"defaults/main.yml": "base_x: ZZS1\nconn: \"{{ base_x }}\"\n",
			"tasks/main.yml": "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ conn }}\", org_id: '1'}\n"},
		"through a secret name": {"defaults/main.yml": "base_x: ZZS1\napp_password: \"{{ base_x }}\"\n", "tasks/main.yml": line("app_password")},
		"anchor":                {"defaults/main.yml": "base: &pw ZZS1\ndb_password: *pw\n", "tasks/main.yml": line("db_password")},
		"object no_log": {"defaults/main.yml": "app_conf: {user: app, code: ZZS1}\n",
			"tasks/main.yml": "- name: gone\n  file: {path: /tmp/x, state: absent}\n  when: app_conf.user == 'app'\n- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ app_conf.code }}\", org_id: '1'}\n"},
		"list of maps no_log": {"defaults/main.yml": "app_users:\n  - {name: app, code: ZZS1}\n",
			"tasks/main.yml": "- name: users\n  user: {name: \"{{ item.name }}\"}\n  loop: \"{{ app_users }}\"\n- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ item.code }}\", org_id: '1'}\n  loop: \"{{ app_users }}\"\n"},
		"family vars": {"vars/Debian.yml": "db_password: ZZS1\n", "vars/RedHat.yml": "db_password: ZZS2\n",
			"tasks/main.yml": "- include_vars: \"{{ ansible_os_family }}.yml\"\n" + line("db_password")},
		"pw":              {"defaults/main.yml": "base_pw: ZZS1\n"},
		"htpasswd":        {"defaults/main.yml": "app_htpasswd: ZZS1\n"},
		"salt":            {"defaults/main.yml": "app_salt: ZZS1\n"},
		"secret_key_base": {"defaults/main.yml": "app_secret_key_base: ZZS1\n"},
		"secretKeyBase":   {"defaults/main.yml": "appSecretKeyBase: ZZS1\n"},
		"command rule":    {"defaults/main.yml": "app_token: \"ZZS1 x\"\n", "tasks/main.yml": "- name: c\n  command: \"setup --token {{ app_token }}\"\n  args: {creates: /etc/x}\n"},
		"lower":           {"defaults/main.yml": "app_token: ZZS1É\n", "tasks/main.yml": line("app_token | lower")},
		"enablerepo":      {"defaults/main.yml": "app_token: \"ZZS1*\"\n", "tasks/main.yml": "- name: p\n  yum: {name: x, enablerepo: \"{{ app_token }}\"}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if files["tasks/main.yml"] == "" {
				files["tasks/main.yml"] = line("x")
			}
			res, err := ConvertRole(writeRole(t, files))
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// A play's vars and a role's parameters that hold a secret reach the
// role's module from a root variable, not as text (#2191).
func TestPlaySecretVars(t *testing.T) {
	role := map[string]string{"roles/web/defaults/main.yml": "db_password: \"\"\nmode: a\n",
		"roles/web/tasks/main.yml": "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ db_password }} {{ mode }}\"}\n"}
	for name, tc := range map[string]struct{ site, want string }{
		"play vars":      {"- hosts: all\n  vars: {db_password: ZZS1, mode: b}\n  roles: [web]\n", "db_password = var.web_db_password"},
		"role parameter": {"- hosts: all\n  roles:\n    - {role: web, db_password: ZZS1, mode: b}\n", "db_password = var.web_db_password"},
		"anchor":         {"- hosts: all\n  vars: {pw: &pw ZZS1}\n  roles:\n    - {role: web, db_password: *pw}\n", "TODO(convert)"},
		"play task":      {"- hosts: all\n  vars: {db_password: ZZS1}\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ db_password }}\"}\n", "TODO(convert)"},
		"name clash": {"- hosts: all\n  roles:\n    - role: ssh\n",
			"user = var.ssh__user"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"site.yml": tc.site, "roles/ssh/defaults/main.yml": "user: ZZS1x\n",
				"roles/ssh/tasks/main.yml": "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ user }}\", org_id: '1'}\n"}
			for k, v := range role {
				files[k] = v
			}
			res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
			if !strings.Contains(string(res.HCL), tc.want) {
				t.Errorf("missing %q:\n%s", tc.want, res.HCL)
			}
		})
	}
}

// No secret reaches a file or a review reason by a path the secret check
// of #2193 missed: through another default's filter, lookup, map field,
// vars/main.yml or alias; an anchor in vars/ or play vars; a no_log use
// in another shape; a no_log task that stays for review; a reason on an
// earlier task; family vars; or a parameter mixing Jinja (#2194).
func TestSecretGraph(t *testing.T) {
	line := func(v string) string {
		return "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ " + v + " }}\"}\n"
	}
	reg := func(expr string) string {
		return "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"" + expr + "\", org_id: '1'}\n"
	}
	readsM := "- name: gone\n  file: {path: /tmp/x, state: absent}\n  when: m.user == 'a'\n"
	loopsL := "- name: gone\n  file: {path: \"/tmp/{{ item }}\", state: absent}\n  loop: \"{{ l }}\"\n"
	for name, files := range map[string]map[string]string{
		"default filter":   {"defaults/main.yml": "base_x: ZZS1\napp_password: \"{{ base_x | default('q') }}\"\n", "tasks/main.yml": line("base_x")},
		"lookup vars":      {"defaults/main.yml": "base_x: ZZS1\napp_password: \"{{ lookup('vars', 'base_x') }}\"\n", "tasks/main.yml": line("base_x")},
		"map field":        {"defaults/main.yml": "base_x: ZZS1\ndb: {password: \"{{ base_x }}\"}\n", "tasks/main.yml": line("base_x")},
		"list of maps":     {"defaults/main.yml": "base_x: ZZS1\ndb:\n  - {password: \"{{ base_x }}\"}\n", "tasks/main.yml": line("base_x")},
		"vars/main Jinja":  {"defaults/main.yml": "base_x: ZZS1\n", "vars/main.yml": "app_password: \"{{ base_x }}\"\n", "tasks/main.yml": line("base_x")},
		"alias computed":   {"defaults/main.yml": "base_x: &a ZZS1\nother: *a\napp_password: \"{{ other }}\"\n", "tasks/main.yml": line("base_x")},
		"vars/main anchor": {"vars/main.yml": "base: &pw ZZS1\ndb_password: *pw\n", "tasks/main.yml": line("base")},
		"no_log concat":    {"defaults/main.yml": "m: {user: a, code: ZZS1}\n", "tasks/main.yml": readsM + reg("{{ 'x' ~ m.code }}")},
		"no_log to_json":   {"defaults/main.yml": "m: {user: a, code: ZZS1}\n", "tasks/main.yml": readsM + reg("{{ m | to_json }}")},
		"no_log list":      {"defaults/main.yml": "l: [ZZS1]\n", "tasks/main.yml": loopsL + reg("{{ item }}") + "  loop: \"{{ l | list }}\"\n"},
		"no_log with_items": {"defaults/main.yml": "l: [ZZS1]\n",
			"tasks/main.yml": loopsL + reg("{{ item }}") + "  with_items: [\"{{ l }}\"]\n"},
		"no_log block": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- no_log: true\n  block:\n    - name: register\n      community.general.redhat_subscription: {activationkey: \"{{ code }}\", org_id: '1'}\n"},
		"no_log include_tasks": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- include_tasks: reg.yml\n  no_log: true\n", "tasks/reg.yml": reg("{{ code }}")},
		"no_log review": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- name: register\n  no_log: true\n  command: \"register {{ code }}\"\n"},
		"no_log loop review": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": reg("{{ code }}{{ item }}") + "  loop: [a]\n"},
		"reason command rule": {"defaults/main.yml": "code: \"ZZS1 x\"\n",
			"tasks/main.yml": "- name: c\n  command: \"setup --code {{ code }}\"\n  args: {creates: /etc/x}\n" + reg("{{ code }}")},
		"reason lower": {"defaults/main.yml": "code: ZZS1É\n", "tasks/main.yml": line("code | lower") + reg("{{ code }}")},
		// The included tasks have no no_log of their own.
		"no_log include, plain task": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- include_tasks: inc.yml\n  no_log: true\n", "tasks/inc.yml": line("code")},
		"no_log import_tasks": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- import_tasks: inc.yml\n  no_log: true\n", "tasks/inc.yml": line("code")},
		"no_log nested include": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- include_tasks: a.yml\n  no_log: true\n", "tasks/a.yml": "- include_tasks: b.yml\n", "tasks/b.yml": line("code")},
		"no_log dynamic include": {"defaults/main.yml": "code: ZZS1\nx: b\n",
			"tasks/main.yml": "- include_tasks: \"{{ x }}.yml\"\n  no_log: true\n", "tasks/b.yml": line("code")},
		// ansible-core runs tasks/b.yml for a nested include_tasks, and
		// tasks/sub/b.yml for a nested import_tasks (#2200).
		"no_log include from tasks": {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": "- include_tasks: sub/a.yml\n  no_log: true\n",
			"tasks/sub/a.yml": "- include_tasks: b.yml\n", "tasks/b.yml": line("code"), "tasks/sub/b.yml": line("other")},
		"no_log import beside": {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": "- include_tasks: sub/a.yml\n  no_log: true\n",
			"tasks/sub/a.yml": "- import_tasks: b.yml\n", "tasks/sub/b.yml": line("code"), "tasks/b.yml": line("other")},
		"include apply no_log": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- include_tasks: {file: inc.yml, apply: {no_log: true}}\n", "tasks/inc.yml": line("code")},
		"include args apply no_log": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- include_tasks: inc.yml\n  args: {apply: {no_log: true}}\n", "tasks/inc.yml": line("code")},
		"no_log alias": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- name: a\n  set_fact: {y: &k \"{{ code }}\"}\n" + reg("x") + "  vars: {z: *k}\n"},
		"no_log vars alias": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- name: a\n  vars: &c {z: \"{{ code }}\"}\n  file: {path: /tmp/x, state: absent}\n" + reg("x") + "  vars: *c\n"},
		"no_log merge": {"defaults/main.yml": "code: ZZS1\n",
			"tasks/main.yml": "- &t\n  name: a\n  file: {path: \"/opt/{{ code }}\", state: directory}\n- <<: *t\n  no_log: true\n"},
		"no_log debug var":    {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": "- no_log: true\n  debug: {var: code}\n"},
		"no_log until":        {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": reg("x") + "  register: o\n  until: o.stdout == code\n"},
		"no_log key Jinja":    {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": "- no_log: true\n  set_fact: {\"{{ code }}_x\": 1}\n"},
		"no_log changed_when": {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": reg("x") + "  register: o\n  changed_when: o.stdout == code\n"},
		"no_log failed_when":  {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": reg("x") + "  register: o\n  failed_when: o.stdout == code\n"},
		"no_log assert that":  {"defaults/main.yml": "code: ZZS1\n", "tasks/main.yml": "- no_log: true\n  assert: {that: code == 'a'}\n"},
		"no_log bare loop":    {"defaults/main.yml": "l: [ZZS1]\n", "tasks/main.yml": loopsL + reg("{{ item }}") + "  with_items: l\n"},
		"statement tie":       {"defaults/main.yml": "base_x: ZZS1\napp_password: \"{% if base_x %}a{% endif %}\"\n", "tasks/main.yml": line("base_x")},
		"no_log list Jinja":   {"defaults/main.yml": "sfx: a\nl: [\"ZZS1{{ sfx | upper }}\"]\n", "tasks/main.yml": reg("{{ l[0] }}")},
		"no_log maps Jinja":   {"defaults/main.yml": "sfx: a\nl: [{a: \"ZZS1{{ sfx | upper }}\"}]\n", "tasks/main.yml": reg("{{ l[0].a }}")},
		// Only the template reads code, so the step's check marks it.
		"no_log template": {"defaults/main.yml": "code: &a ZZS1\nl: [*a]\n", "templates/t.j2": "{{ code }}\n",
			"tasks/main.yml": loopsL + "- name: t\n  no_log: true\n  template: {src: t.j2, dest: /etc/x}\n"},
		"family vars": {"vars/Debian.yml": "code: ZZS1\n", "vars/RedHat.yml": "code: ZZS2\n",
			"tasks/main.yml": "- include_vars: \"{{ ansible_os_family }}.yml\"\n" + line("code") + reg("{{ code }}")},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, files))
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
	role := map[string]string{"roles/web/defaults/main.yml": "db_password: \"\"\ncode: a\napp_password: ZZS9\nbase: \"\"\n", "roles/web/meta/main.yml": "allow_duplicates: true\n",
		"v.yml": "db_password: \"{{ base }}\"\n", "w.yml": "base: ZZS1\n",
		"roles/web/tasks/main.yml": line("db_password") + line("app_password") + "- name: register\n  no_log: true\n  command: \"register {{ code }}\"\n"}
	for name, tc := range map[string]struct{ site, want string }{
		"play vars anchor":     {"- hosts: all\n  vars: {base: &pw ZZS1, db_password: *pw}\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ base }}\"}\n", "TODO(convert)"},
		"no_log parameter":     {"- hosts: all\n  roles:\n    - {role: web, code: ZZS1}\n", "= var.web_code"},
		"mixed parameter":      {"- hosts: all\n  roles:\n    - {role: web, db_password: \"ZZS1{{ inventory_hostname }}\"}\n", "TODO(convert)"},
		"play vars ties":       {"- hosts: all\n  vars: {base: ZZS1, db_password: \"{{ base }}\"}\n  roles: [web]\n", "= var.web_base"},
		"vars_files ties":      {"- hosts: all\n  vars: {base: ZZS1}\n  vars_files: [v.yml]\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ base }}\"}\n", "TODO(convert)"},
		"vars_files ties back": {"- hosts: all\n  vars: {db_password: \"{{ base }}\"}\n  vars_files: [w.yml]\n  tasks:\n    - name: l\n      lineinfile: {path: /etc/x, line: \"pw={{ base }}\"}\n", "TODO(convert)"},
		"empty parameter":      {"- hosts: all\n  roles:\n    - {role: web, app_password: \"\"}\n", "app_password = \"\""},
		// The alias call shares the withheld secret's root; the literal pw
		// gets its own, not one keyed on the anchor's name.
		"alias parameter": {"- hosts: all\n  vars: {x: &pw ZZS1}\n  roles:\n    - {role: web, app_password: *pw}\n    - {role: web, app_password: pw}\n", "app_password = var.web_2_app_password"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"site.yml": tc.site}
			for k, v := range role {
				files[k] = v
			}
			res, err := ConvertWith(filepath.Join(writeRole(t, files), "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
			if !strings.Contains(string(res.HCL), tc.want) {
				t.Errorf("missing %q:\n%s", tc.want, res.HCL)
			}
		})
	}
}

// A no_log task's variable that another task loops over stays out of
// sensitive, since a loop reads it at plan time (#2194).
func TestNoLogPlanRead(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "rhsm_key: a\n",
		"tasks/main.yml": "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ rhsm_key }}\", org_id: '1'}\n" +
			"- name: g\n  file: {path: \"/tmp/{{ item }}\", state: absent}\n  loop: \"{{ [rhsm_key] }}\"\n"}))
	if err != nil {
		t.Fatal(err)
	}
	if v := string(res.Files["variables.tf"]); strings.Contains(v, "sensitive") {
		t.Errorf("a variable a loop reads is sensitive:\n%s", v)
	}
}

// What no_log doesn't cover kept its default under the per-name scan: a
// when on a no_log task, a task that turns its block's no_log off (#2194),
// and what a no_log template doesn't read (#2200). The no_log gate now
// withholds them all (#2220 rescan 15).
func TestNoLogKeeps(t *testing.T) {
	for name, task := range map[string]string{
		"when":         "- name: r\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ code }}\", org_id: '1'}\n  when: flag == 'on'\n",
		"template":     "- name: t\n  no_log: true\n  template: {src: t.j2, dest: /etc/x}\n",
		"no_log false": "- no_log: true\n  block:\n    - name: l\n      no_log: false\n      file: {path: \"/opt/{{ flag }}\", state: directory}\n",
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "code: a\nflag: \"on\"\n", "tasks/main.yml": task, "t.j2": "{{ code }}\n"}))
			if err != nil {
				t.Fatal(err)
			}
			// no_log anywhere in the role now withholds every default
			// (#2220 rescan 15), where the per-name scan kept flag.
			if strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`") {
				t.Errorf("flag kept its default:\n%s", res.Files["README.md"])
			}
		})
	}
}

// An include_vars name built from a variable the user sets, as
// "{{ site }}.yml" is, could load a file outside the tree the secret scan
// reads, so it withholds every name; one built from a fact Ansible sets,
// or a literal, is still read (#2262).
func TestIncludeVarsJinjaNameLeaves(t *testing.T) {
	out := "db_password: \"{{ seed }}\"\n"
	inc := "- include_vars: \"{{ site }}.yml\"\n" + plainLine("seed")
	// The role is at role/ and the file it reaches at the top, above it.
	for name, files := range map[string]map[string]string{
		"role default": {"defaults/main.yml": "seed: ZZS1\nsite: ../../outside\n", "vars/a.yml": "x: 1\n", "tasks/main.yml": inc, "../outside.yml": out},
		"task var": {"defaults/main.yml": "seed: ZZS1\n", "vars/a.yml": "x: 1\n", "../outside.yml": out,
			"tasks/main.yml": "- include_vars: \"{{ site }}.yml\"\n  vars: {site: ../../outside}\n" + plainLine("seed")},
		// Set nowhere in the role: an extra var or the play gives it.
		"extra var": {"defaults/main.yml": "seed: ZZS1\n", "vars/a.yml": "x: 1\n", "tasks/main.yml": inc, "../outside.yml": out},
	} {
		t.Run(name, func(t *testing.T) { roleLeaks(t, files) })
	}
	t.Run("absolute", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "outside.yml"), out)
		roleLeaks(t, map[string]string{"defaults/main.yml": "seed: ZZS1\nsite: " + filepath.Join(dir, "outside") + "\n", "vars/a.yml": "x: 1\n", "tasks/main.yml": inc})
	})
	// The play is at p/, its role at p/roles/r/, and the file above p/.
	up := "../../../../outside"
	play := func(site, inv string) func(t *testing.T) {
		return func(t *testing.T) {
			dir := writeRole(t, map[string]string{"p/site.yml": site, "outside.yml": out,
				"p/roles/r/defaults/main.yml": "seed: ZZS1\n", "p/roles/r/vars/a.yml": "x: 1\n", "p/roles/r/tasks/main.yml": inc})
			opts := Options{Roles: true}
			if inv != "" {
				writeFile(t, filepath.Join(dir, "p", "hosts.yml"), inv)
				i, err := ReadInventory(filepath.Join(dir, "p", "hosts.yml"))
				if err != nil {
					t.Fatal(err)
				}
				opts.Inventory = i
			}
			res, err := ConvertWith(filepath.Join(dir, "p", "site.yml"), opts)
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		}
	}
	t.Run("play var", play("- hosts: all\n  vars: {site: "+up+"}\n  roles: [r]\n", ""))
	t.Run("role parameter", play("- hosts: all\n  roles:\n    - {role: r, site: "+up+"}\n", ""))
	t.Run("inventory var", play("- hosts: all\n  roles: [r]\n", "all:\n  hosts: {h1: {}}\n  vars: {site: "+up+"}\n"))
	t.Run("play task", func(t *testing.T) {
		dir := writeRole(t, map[string]string{"outside.yml": out, "p/vars/a.yml": "x: 1\n",
			"p/site.yml": "- hosts: all\n  vars: {seed: ZZS1, site: ../../outside}\n  tasks:\n    - include_vars: \"{{ site }}.yml\"\n    - name: l\n      file: {path: \"/opt/v={{ seed }}\", state: directory}\n"})
		res, err := ConvertWith(filepath.Join(dir, "p", "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, "ZZS")
	})
}

// The family pattern and a literal under vars/ keep a plain default that
// nothing ties (#2262).
func TestIncludeVarsJinjaNameKeeps(t *testing.T) {
	for name, task := range map[string]string{
		"family":       "- include_vars: \"{{ ansible_os_family }}.yml\"\n",
		"distribution": "- include_vars: \"{{ ansible_distribution }}-{{ ansible_distribution_major_version }}.yml\"\n",
		"literal":      "- include_vars: Debian.yml\n",
		"literal vars": "- include_vars: vars/Debian.yml\n",
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "flag: \"on\"\n", "vars/Debian.yml": "x: 1\n", "vars/Ubuntu-24.yml": "x: 2\n",
				"tasks/main.yml": task + plainLine("flag")}))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`") {
				t.Errorf("flag lost its default:\n%s", res.Files["README.md"])
			}
		})
	}
}

// An include_vars name built from the ansible_facts dictionary isn't a
// host fact once the tree sets that dictionary, or the fact by its own
// name: the value could hold ../ and load a file outside the tree.
func TestIncludeVarsFactsOverride(t *testing.T) {
	out := "db_password: \"{{ seed }}\"\n"
	over := "{ansible_facts: {os_family: ../../outside, distribution: ../../outside}}"
	for _, name := range []string{"{{ ansible_facts.os_family }}.yml", "{{ ansible_facts['os_family'] }}.yml", "{{ ansible_facts.distribution }}.yml"} {
		inc := "- include_vars: \"" + name + "\"\n"
		for src, files := range map[string]map[string]string{
			"vars/main": {"vars/main.yml": "ansible_facts: {os_family: ../../outside, distribution: ../../outside}\n", "tasks/main.yml": inc + plainLine("seed")},
			"defaults":  {"defaults/main.yml": "seed: ZZS1\nansible_facts: {os_family: ../../outside, distribution: ../../outside}\n", "tasks/main.yml": inc + plainLine("seed")},
			"set_fact":  {"tasks/main.yml": "- set_fact: " + over + "\n" + inc + plainLine("seed")},
			"task vars": {"tasks/main.yml": inc + "  vars: " + over + "\n" + plainLine("seed")},
			"plain fact": {"defaults/main.yml": "seed: ZZS1\nansible_os_family: ../../outside\nansible_distribution: ../../outside\n",
				"tasks/main.yml": inc + plainLine("seed")},
		} {
			if files["defaults/main.yml"] == "" {
				files["defaults/main.yml"] = "seed: ZZS1\n"
			}
			files["vars/a.yml"], files["../outside.yml"] = "x: 1\n", out
			t.Run(name+"/"+src, func(t *testing.T) { roleLeaks(t, files) })
		}
		// The play is at p/, its role at p/roles/r/, and the file above p/.
		up := "{os_family: ../../../../outside, distribution: ../../../../outside}"
		for src, site := range map[string]string{
			"play vars":   "- hosts: all\n  vars: {ansible_facts: " + up + "}\n  roles: [r]\n",
			"pre_tasks":   "- hosts: all\n  pre_tasks:\n    - set_fact: {ansible_facts: " + up + "}\n  roles: [r]\n",
			"group_vars":  "- hosts: all\n  roles: [r]\n",
			"play task":   "- hosts: all\n  tasks:\n    - set_fact: {ansible_facts: " + up + "}\n    - include_role: {name: r}\n",
			"role params": "- hosts: all\n  roles:\n    - {role: r, ansible_facts: " + up + "}\n",
		} {
			t.Run(name+"/"+src, func(t *testing.T) {
				dir := writeRole(t, map[string]string{"p/site.yml": site, "outside.yml": out, "p/group_vars/all.yml": "ansible_facts: " + up + "\n",
					"p/roles/r/defaults/main.yml": "seed: ZZS1\n", "p/roles/r/vars/a.yml": "x: 1\n", "p/roles/r/tasks/main.yml": inc + plainLine("seed")})
				if src != "group_vars" {
					writeFile(t, filepath.Join(dir, "p", "group_vars", "all.yml"), "x: 1\n")
				}
				res, err := ConvertWith(filepath.Join(dir, "p", "site.yml"), Options{Roles: true})
				if err != nil {
					t.Fatal(err)
				}
				leaks(t, res, "ZZS")
			})
		}
		t.Run(name+"/play include_vars", func(t *testing.T) {
			dir := writeRole(t, map[string]string{"outside.yml": out, "p/vars/a.yml": "x: 1\n",
				"p/site.yml": "- hosts: all\n  vars: {seed: ZZS1, ansible_facts: {os_family: ../../outside, distribution: ../../outside}}\n  tasks:\n    - include_vars: \"" + name + "\"\n    - name: l\n      file: {path: \"/opt/v={{ seed }}\", state: directory}\n"})
			res, err := ConvertWith(filepath.Join(dir, "p", "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
}

// .. built from quoted pieces stays a .. once Ansible joins them, so the
// name withholds, whether or not a file in the tree matches its shape.
func TestIncludeVarsQuotedDotDot(t *testing.T) {
	out := "db_password: \"{{ seed }}\"\n"
	for _, name := range []string{"{{ '.' + '.' }}/{{ '.' + '.' }}/outside.yml", "{{ '.' }}{{ '.' }}/{{ '.' }}{{ '.' }}/outside.yml", "{{ '.' ~ '.' }}/{{ \".\" ~ \".\" }}/outside.yml"} {
		for _, decoy := range []bool{false, true} {
			files := map[string]string{"defaults/main.yml": "seed: ZZS1\n", "vars/a.yml": "x: 1\n", "../outside.yml": out,
				"tasks/main.yml": "- include_vars: \"" + name + "\"\n" + plainLine("seed")}
			if decoy {
				files["vars/p/q/outside.yml"] = "x: 1\n"
			}
			t.Run(fmt.Sprint(name, decoy), func(t *testing.T) { roleLeaks(t, files) })
		}
	}
}

// A fact name with no override, and quoted pieces that stay under vars/,
// still convert.
func TestIncludeVarsFactsKeeps(t *testing.T) {
	for name, task := range map[string]string{
		"family":      "- include_vars: \"{{ ansible_os_family }}.yml\"\n",
		"facts dict":  "- include_vars: \"{{ ansible_facts.os_family }}.yml\"\n",
		"facts index": "- include_vars: \"{{ ansible_facts['os_family'] }}.yml\"\n",
		"quoted":      "- include_vars: \"{{ 'Deb' + 'ian' }}.yml\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": "flag: \"on\"\n", "vars/Debian.yml": "x: 1\n", "vars/RedHat.yml": "x: 2\n",
				"tasks/main.yml": task + plainLine("flag")}))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(res.Files["README.md"]), "`flag` | `\"on\"`") {
				t.Errorf("flag lost its default:\n%s", res.Files["README.md"])
			}
		})
	}
}

// A name Ansible expands, from ~ to a home directory or from $VAR or
// ${VAR} to the environment, could load a file outside the tree, so it
// withholds even when a file in the tree has its shape; so does a name
// with a \, a separator on Windows.
func TestIncludeVarsExpandedName(t *testing.T) {
	for name, decoy := range map[string]string{
		"~/outside.yml":                       "vars/~/outside.yml",
		"~root/outside.yml":                   "vars/~root/outside.yml",
		"{{ '~' }}/outside.yml":               "vars/~/outside.yml",
		"~{{ '' }}/outside.yml":               "vars/~/outside.yml",
		"{{ '~' + 'root' }}/outside.yml":      "vars/~root/outside.yml",
		"$UPDIR/outside.yml":                  "vars/$UPDIR/outside.yml",
		"${UPDIR}/outside.yml":                "vars/${UPDIR}/outside.yml",
		"{{ '$' + 'UPDIR' }}/q/outside.yml":   "vars/p/q/outside.yml", // no $ in the file's path
		"{{ '$' + 'UPDIR' }}/outside.yml":     "vars/$UPDIR/outside.yml",
		"{{ ansible_os_family }}$UPDIR/o.yml": "vars/Debian$UPDIR/o.yml",
		`..\..\outside.yml`:                   `vars/..\..\outside.yml`,
		`\outside.yml`:                        `vars/\outside.yml`, // rooted on Windows
	} {
		// t.TempDir names its folder for the test, and a $ there would
		// withhold on its own.
		t.Run(strings.ReplaceAll(name, "$", "S"), func(t *testing.T) {
			roleLeaks(t, map[string]string{"defaults/main.yml": "seed: ZZS1\n", "vars/a.yml": "x: 1\n", decoy: "x: 1\n",
				"tasks/main.yml": "- include_vars: '" + strings.ReplaceAll(name, "'", "''") + "'\n" + plainLine("seed")})
		})
	}
	for _, d := range []string{"~/x", "$UPDIR/x"} {
		t.Run("dir "+strings.ReplaceAll(d, "$", "S"), func(t *testing.T) {
			roleLeaks(t, map[string]string{"defaults/main.yml": "seed: ZZS1\n", "vars/a.yml": "x: 1\n", "vars/" + d + "/a.yml": "x: 1\n",
				"tasks/main.yml": "- include_vars: {dir: '" + d + "'}\n" + plainLine("seed")})
		})
	}
}

// Each OS fact a name reads, set by the tree under its own name, could
// hold ../ (see factNames).
func TestIncludeVarsInjectedFacts(t *testing.T) {
	for fact, name := range map[string]string{
		"ansible_os_family":                  "{{ ansible_os_family }}.yml",
		"ansible_distribution":               "{{ ansible_distribution }}.yml",
		"ansible_distribution_version":       "{{ ansible_distribution_version }}.yml",
		"ansible_distribution_major_version": "{{ ansible_distribution_major_version }}.yml",
	} {
		set := "{" + fact + ": ../../outside}"
		inc := "- include_vars: \"" + name + "\"\n"
		for src, files := range map[string]map[string]string{
			"defaults":  {"defaults/main.yml": "seed: ZZS1\n" + fact + ": ../../outside\n", "tasks/main.yml": inc + plainLine("seed")},
			"vars/main": {"vars/main.yml": fact + ": ../../outside\n", "tasks/main.yml": inc + plainLine("seed")},
			"set_fact":  {"tasks/main.yml": "- set_fact: " + set + "\n" + inc + plainLine("seed")},
			"task vars": {"tasks/main.yml": inc + "  vars: " + set + "\n" + plainLine("seed")},
		} {
			if files["defaults/main.yml"] == "" {
				files["defaults/main.yml"] = "seed: ZZS1\n"
			}
			files["vars/a.yml"], files["../outside.yml"] = "x: 1\n", "db_password: \"{{ seed }}\"\n"
			t.Run(fact+"/"+src, func(t *testing.T) { roleLeaks(t, files) })
		}
	}
}

// Ansible expands $VAR anywhere in the path it loads, so a file the
// include reaches whose own path in the tree holds a $ could load another
// file, outside the tree too: every value is withheld.
func TestIncludeVarsDollarInTreePath(t *testing.T) {
	for name, c := range map[string]struct{ task, file string }{
		"dir subdir":         {"- include_vars: {dir: extra}\n", "vars/extra/$UPDIR/b.yml"},
		"dir file":           {"- include_vars: {dir: extra}\n", "vars/extra/b$T.yml"},
		"dir nested braces":  {"- include_vars: {dir: extra}\n", "vars/extra/a/${X}/b.yml"},
		"fileglob":           {"- include_vars: \"{{ item }}\"\n  with_fileglob: ['vars/extra2/*.yml']\n", "vars/extra2/b$T.yml"},
		"fileglob role_path": {"- include_vars: \"{{ item }}\"\n  with_fileglob: ['{{ role_path }}/vars/extra2/*.yml']\n", "vars/extra2/b$T.yml"},
		"first_found":        {"- include_vars: \"{{ item }}\"\n  with_first_found: [a.yml]\n", "vars/x/$UPDIR/c.yml"},
		"fact name":          {"- include_vars: \"{{ ansible_os_family }}.yml\"\n", "vars/De$X.yml"},
		"outside vars":       {"- include_vars: {dir: extra}\n", "files/b$T.yml"},
	} {
		t.Run(name, func(t *testing.T) {
			roleLeaks(t, map[string]string{"defaults/main.yml": "seed: ZZS1\n", "vars/a.yml": "x: 1\n", "vars/extra/a.yml": "x: 1\n", "vars/extra2/a.yml": "x: 1\n",
				c.file: "x: 1\n", "tasks/main.yml": c.task + plainLine("seed")})
		})
	}
}

// The tree's own path expands as well.
func TestIncludeVarsDollarInRolePath(t *testing.T) {
	dir := filepath.Join(writeRole(t, map[string]string{"a$B/role/defaults/main.yml": "seed: ZZS1\n", "a$B/role/vars/Debian.yml": "x: 1\n",
		"a$B/role/tasks/main.yml": "- include_vars: \"{{ ansible_os_family }}.yml\"\n" + plainLine("seed")}), "a$B", "role")
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, res, "ZZS")
}

// So does the path a link to the tree leads to.
func TestIncludeVarsDollarInLinkedRolePath(t *testing.T) {
	top := writeRole(t, map[string]string{"real$B/role/defaults/main.yml": "seed: ZZS1\n", "real$B/role/vars/Debian.yml": "x: 1\n",
		"real$B/role/tasks/main.yml": "- include_vars: \"{{ ansible_os_family }}.yml\"\n" + plainLine("seed")})
	if err := os.Symlink(filepath.Join(top, "real$B"), filepath.Join(top, "lnk")); err != nil {
		t.Skip(err)
	}
	res, err := ConvertRole(filepath.Join(top, "lnk", "role"))
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, res, "ZZS")
}

// And the link's own path, as given, when what it leads to has no $.
func TestIncludeVarsDollarInLinkName(t *testing.T) {
	top := writeRole(t, map[string]string{"plain/role/defaults/main.yml": "seed: ZZS1\n", "plain/role/vars/Debian.yml": "x: 1\n",
		"plain/role/tasks/main.yml": "- include_vars: \"{{ ansible_os_family }}.yml\"\n" + plainLine("seed")})
	if err := os.Symlink(filepath.Join(top, "plain"), filepath.Join(top, "l$K")); err != nil {
		t.Skip(err)
	}
	res, err := ConvertRole(filepath.Join(top, "l$K", "role"))
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, res, "ZZS")
}
