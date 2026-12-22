// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"

	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// A stat probe becomes a conn3x_command data source testing the path the
// way stat's default follow: false does, so a dangling link exists too,
// with no postcondition, as a missing path isn't a failure. X.stat.exists
// and its negation become tests of the exit code (#1344).
func TestConvertRoleStatProbe(t *testing.T) {
	res, err := ConvertRole(filepath.Join("testdata", "role", "stat"))
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.Files["main.circuit.hcl"])
	for _, want := range []string{
		"data \"conn3x_command\" \"passwd\" {\n  for_each = var.hosts\n  command  = \"[ -e '/etc/passwd' ] || [ -L '/etc/passwd' ]\"",
		`command  = "[ -e '/tmp/stat-missing' ] || [ -L '/tmp/stat-missing' ]"`,
		"when = data.conn3x_command.passwd[each.key].exit_code == 0\n",
		"when = data.conn3x_command.missing[each.key].exit_code == 0\n",
		"when = data.conn3x_command.passwd[each.key].exit_code == 0 && !(data.conn3x_command.missing[each.key].exit_code == 0)\n",
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("missing %q:\n%s", want, hcl)
		}
	}
	if strings.Contains(hcl, "postcondition") {
		t.Errorf("a stat probe has no postcondition:\n%s", hcl)
	}
	if res.Converted != 5 || len(res.Review) != 0 {
		t.Errorf("converted %d, review %+v", res.Converted, res.Review)
	}
}

// The other spellings of X.stat.exists that Jinja reads the same convert
// too, as do get_checksum, get_mime and get_attributes set to false,
// which only skip work stat would do (#1412).
func TestRoleStatExistsForms(t *testing.T) {
	yes, no := "data.conn3x_command.x[each.key].exit_code == 0", "data.conn3x_command.x[each.key].exit_code != 0"
	for when, want := range map[string]string{
		"x.stat.exists | bool":       yes,
		"x.stat.exists|bool":         yes,
		"(x.stat.exists | bool)":     yes,
		"not x.stat.exists | bool":   "!(" + yes + ")",
		"x.stat.exists == true":      yes,
		"x.stat.exists==True":        yes,
		"x.stat.exists != false":     yes,
		"x.stat.exists != False":     yes,
		"x.stat.exists is true":      yes,
		"x.stat.exists is not false": yes,
		"x.stat.exists == false":     no,
		"x.stat.exists == False":     no,
		"x.stat.exists != true":      no,
		"x.stat.exists!=True":        no,
		"x.stat.exists is false":     no,
		"x.stat.exists is not true":  no,
	} {
		tasks := "- stat: { path: /etc/x, get_checksum: false, get_mime: no, get_attributes: False }\n  register: x\n- file: { path: /etc/y, state: directory }\n  when: " + when + "\n"
		res, err := ConvertRole(writeRole(t, map[string]string{"tasks/main.yml": tasks}))
		if err != nil {
			t.Fatal(err)
		}
		if hcl := string(res.Files["main.circuit.hcl"]); !strings.Contains(hcl, "when = "+want+"\n") || len(res.Review) != 0 {
			t.Errorf("%s: want when = %s, review %+v:\n%s", when, want, res.Review, hcl)
		}
	}
}

// What stays of a stat probe, each with a reason naming what it can't
// carry: follow: true, any argument but path, a path the converter can't
// fill in or Ansible would expand, a when on any field but exists, and a
// command probe's field on a stat probe. One with a when, or after a
// change, converts; see TestRoleProbeAfterChanges.
func TestRoleStatProbeStays(t *testing.T) {
	for _, c := range []struct{ tasks, want string }{
		{"- stat: { path: /etc/x, follow: true }\n  register: x\n", "sets follow: true"},
		{"- stat: { path: /etc/x, get_checksum: true }\n  register: x\n", "sets get_checksum to something other than false"},
		{"- stat: { path: /etc/x, get_mime: 'false' }\n  register: x\n", "sets get_mime to something other than false"},
		{"- stat: { path: /etc/x, get_md5: false }\n  register: x\n", "sets get_md5, which the converter can't translate yet"},
		{"- stat: { path: /etc/x }\n  register: x\n- file: { path: /etc/y, state: directory }\n  when: x.stat.exists and other_flag\n", "uses when"},
		{"- stat: { path: /etc/x }\n  register: x\n- file: { path: /etc/y, state: directory }\n  when: x.stat.exists | int\n", "uses when"},
		{"- stat: { path: /etc/x }\n  register: x\n- file: { path: /etc/y, state: directory }\n  when: x.stat.exists == 'true'\n", "uses when"},
		{"- stat: { path: /etc/x }\n  register: x\n- file: { path: /etc/y, state: directory }\n  when: x.stat.exists == TRUE\n", "uses when"},
		{"- stat: { path: /etc/x }\n  register: x\n- file: { path: /etc/y, state: directory }\n  when: x.stat.exists is True\n", "uses when"},
		{"- stat: { path: /etc/$HOME/x }\n  register: x\n", "sets a path with a $ in it"},
		{"- stat: { path: ~/.bashrc }\n  register: x\n", "sets a path starting with ~"},
		{"- stat: { path: /etc/x }\n  register: x\n- file: { path: /etc/y, state: directory }\n  when: x.stat.isdir\n", "reads x.stat.isdir, and the converted stat probe only tests whether the path exists"},
		{"- stat: { path: /etc/x }\n  register: x\n- file: { path: /etc/y, state: directory }\n  when: x.stat.exists and x.stat.mode == '0644'\n", "reads x.stat.mode"},
		{"- stat: { path: /etc/x }\n  register: x\n- file: { path: /etc/y, state: directory }\n  when: x.rc == 0\n", "uses when, which the converter can't translate yet"},
	} {
		res, err := ConvertRole(writeRole(t, map[string]string{"tasks/main.yml": c.tasks, "defaults/main.yml": "app_conf: /etc/app.conf\n"}))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range res.Review {
			got = append(got, r.Reason)
		}
		if len(got) != 1 || !strings.Contains(got[0], c.want) {
			t.Errorf("%s: want one review with %q, got %q", c.tasks, c.want, got)
		}
	}
}

// A stat path that is, or holds, a role default tests the variable, quoted
// for the shell when the plan has its value, with the validations a path
// needs: absolute when it starts the path, and no $, which stat expands
// from the environment, or NUL. The whens that read it convert too.
func TestRoleStatDefaultPath(t *testing.T) {
	r := func(v string) string { return `${replace(var.` + v + `, "'", "'\\''")}` }
	for _, c := range []struct{ path, cmd, abs string }{
		{`"{{ app_conf }}"`, "[ -e '" + r("app_conf") + "' ] || [ -L '" + r("app_conf") + "' ]", "app_conf"},
		{`"{{ app_dir }}/PG_VERSION"`, "[ -e '" + r("app_dir") + "/PG_VERSION' ]", "app_dir"},
		{`"/tmp/app-{{ app_version }}.rpm"`, "[ -e '/tmp/app-" + r("app_version") + ".rpm' ]", ""},
	} {
		tasks := "- stat: { path: " + c.path + " }\n  register: x\n- file: { path: /etc/y, state: directory }\n  when: not x.stat.exists\n"
		res, err := ConvertRole(writeRole(t, map[string]string{"tasks/main.yml": tasks, "defaults/main.yml": "app_conf: /etc/app.conf\napp_dir: /var/lib/app\napp_version: '1.2'\n"}))
		if err != nil {
			t.Fatal(err)
		}
		hcl, vars := string(res.Files["main.circuit.hcl"]), string(res.Files["variables.tf"])
		if !strings.Contains(hcl, "command  = \""+c.cmd) || !strings.Contains(hcl, "when = !(data.conn3x_command.x[each.key].exit_code == 0)\n") || len(res.Review) != 0 {
			t.Errorf("%s: want command %s and the when, review %+v:\n%s", c.path, c.cmd, res.Review, hcl)
		}
		for _, v := range []string{"app_dir", "app_conf", "app_version"} {
			if !strings.Contains(c.path, v) {
				continue
			}
			for _, want := range []string{`!strcontains(var.` + v + `, "$")`, `!strcontains(var.` + v + `, "\u0000")`} {
				if !strings.Contains(vars, want) {
					t.Errorf("%s: want validation %s:\n%s", c.path, want, vars)
				}
			}
			if abs := strings.Contains(vars, `startswith(var.`+v+`, "/")`); abs != (v == c.abs) {
				t.Errorf("%s: absolute-path validation on %s is %v:\n%s", c.path, v, abs, vars)
			}
		}
	}
}

// A caller can set the variable to anything, so a value holding ', ; and
// a command substitution is still one word to the shell: the probe tests
// that path and runs nothing in it.
func TestRoleStatDefaultPathQuoting(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	res, err := ConvertRole(writeRole(t, map[string]string{
		"tasks/main.yml":    "- stat: { path: \"{{ app_conf }}\" }\n  register: x\n",
		"defaults/main.yml": "app_conf: /etc/app.conf\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	f, diags := hclsyntax.ParseConfig(res.Files["main.circuit.hcl"], "main.circuit.hcl", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	var expr hcl.Expression
	for _, b := range f.Body.(*hclsyntax.Body).Blocks {
		if b.Type == "data" && b.Labels[1] == "x" {
			expr = b.Body.Attributes["command"].Expr
		}
	}
	if expr == nil {
		t.Fatalf("no probe:\n%s", res.Files["main.circuit.hcl"])
	}
	dir := t.TempDir()
	for _, v := range []string{
		dir + "/x'; touch " + dir + "/pwned; '",
		dir + "/$(touch " + dir + "/pwned)\n`touch " + dir + "/pwned`",
	} {
		ctx := &hcl.EvalContext{
			Variables: map[string]cty.Value{"var": cty.ObjectVal(map[string]cty.Value{"app_conf": cty.StringVal(v)})},
			Functions: map[string]function.Function{"replace": funcs.ReplaceFunc},
		}
		cmd, diags := expr.Value(ctx)
		if diags.HasErrors() {
			t.Fatal(diags)
		}
		run := func() int {
			err := exec.Command("sh", "-c", cmd.AsString()).Run()
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			return 0
		}
		if code := run(); code != 1 {
			t.Errorf("%q: exit %d before the path exists, want 1", v, code)
		}
		if err := os.MkdirAll(filepath.Dir(v), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(v, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if code := run(); code != 0 {
			t.Errorf("%q: exit %d once the path exists, want 0", v, code)
		}
		if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
			t.Fatalf("%q ran a command: %s", v, cmd.AsString())
		}
	}
}

// What stays of a stat probe on a role default, each with a reason: a
// value of its own that isn't absolute or Ansible would expand, a default
// built from others, and a path under ~.
func TestRoleStatDefaultPathStays(t *testing.T) {
	for _, c := range []struct{ defaults, path, want string }{
		{"app_conf: etc/app.conf\n", `"{{ app_conf }}"`, `would be "{{ app_conf }}" with the role's own value of "app_conf"`},
		{"app_conf: /etc/$APP\n", `"{{ app_conf }}"`, "Conn3x and Ansible read differently"},
		{"app_conf: ~/app.conf\n", `"{{ app_conf }}"`, `"app_conf"`},
		{"app_conf: /etc/app.conf\n", `"etc/{{ app_conf }}"`, "isn't an absolute path"},
		{"app_conf: /etc/app.conf\n", `"~/{{ app_conf }}"`, "starting with ~"},
		{"app_dir: /etc/app\napp_conf: \"{{ app_dir }}/app.conf\"\n", `"{{ app_conf }}"`, "which is built from other defaults"},
	} {
		res, err := ConvertRole(writeRole(t, map[string]string{"tasks/main.yml": "- stat: { path: " + c.path + " }\n  register: x\n", "defaults/main.yml": c.defaults}))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range res.Review {
			got = append(got, r.Reason)
		}
		if len(got) != 1 || !strings.Contains(got[0], c.want) {
			t.Errorf("%s with %s: want one review with %q, got %q", c.path, c.defaults, c.want, got)
		}
	}
}

// A probe that reads a value from vars/<family>.yml looks it up by the
// host's family, as a step's argument does, both early and after a
// change. A family whose file doesn't set it, or sets it with Jinja,
// stays, each with its own reason (#1522).
func TestRoleProbeFamilyValue(t *testing.T) {
	// How it translates, not what the structural rule withholds (#2220).
	noFreeTextRule(t)
	include := "- include_vars: \"{{ ansible_facts.os_family }}.yml\"\n"
	probes := "- stat: { path: \"{{ env_file }}\" }\n  register: x\n- command: \"{{ daemon_dir }}{{ daemon }} -v\"\n  changed_when: false\n  register: v\n- file: { path: /etc/y, state: directory }\n  when: [x.stat.exists, v.rc == 0]\n"
	debian := "env_file: /etc/default/app\ndaemon_dir: /usr/sbin/\ndaemon: apache2\n"
	redhat := "env_file: /etc/sysconfig/app\ndaemon_dir: /usr/sbin/\ndaemon: httpd\n"
	for _, before := range []string{"", "- file: { path: /etc/z, state: directory }\n"} {
		res, err := ConvertRole(writeRole(t, map[string]string{
			"tasks/main.yml":  include + before + probes,
			"vars/Debian.yml": debian,
			"vars/RedHat.yml": redhat,
		}))
		if err != nil {
			t.Fatal(err)
		}
		hcl := string(res.Files["main.circuit.hcl"])
		for _, want := range []string{
			`{ debian = "[ -e '/etc/default/app' ] || [ -L '/etc/default/app' ]", redhat = "[ -e '/etc/sysconfig/app' ] || [ -L '/etc/sysconfig/app' ]" }[local.os_family[each.key]]`,
			`{ debian = "exec /usr/sbin/apache2 -v", redhat = "exec /usr/sbin/httpd -v" }[local.os_family[each.key]]`,
			`data "conn3x_host" "facts"`,
		} {
			if !strings.Contains(hcl, want) {
				t.Errorf("after %q: missing %s in\n%s", before, want, hcl)
			}
		}
		if len(res.Review) != 0 {
			t.Errorf("after %q: review %+v", before, res.Review)
		}
	}
	for redhat, want := range map[string]string{
		"daemon_dir: /usr/sbin/\ndaemon: httpd\n":                                 `refers to "env_file", which vars/RedHat.yml doesn't set as plain text, and a probe needs it for every family`,
		"env_file: \"/etc/{{ d }}/app\"\ndaemon_dir: /usr/sbin/\ndaemon: httpd\n": `refers to "env_file", which vars/RedHat.yml sets to a Jinja expression, and a probe needs it as plain text for every family`,
	} {
		res, err := ConvertRole(writeRole(t, map[string]string{
			"tasks/main.yml":  include + probes,
			"vars/Debian.yml": debian,
			"vars/RedHat.yml": redhat,
		}))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range res.Review {
			got = append(got, r.Reason)
		}
		if len(got) < 1 || !strings.Contains(got[0], want) {
			t.Errorf("%s: want %q first, got %q", redhat, want, got)
		}
	}
	// A variable a set_fact defaults to the file's value takes the
	// caller's when set, held to what a role default in the path is.
	res, err := ConvertRole(writeRole(t, map[string]string{
		"tasks/main.yml":  include + "- set_fact: { env_file: \"{{ __env_file }}\" }\n  when: env_file is not defined\n" + probes,
		"vars/Debian.yml": "__" + debian,
		"vars/RedHat.yml": "__" + redhat,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 0 {
		t.Errorf("review %+v", res.Review)
	}
	if want := `command  = var.env_file != null ? "[ -e '${replace(var.env_file, "'", "'\\''")}' ] || [ -L '${replace(var.env_file, "'", "'\\''")}' ]" : { debian = "[ -e '/etc/default/app' ]`; !strings.Contains(string(res.Files["main.circuit.hcl"]), want) {
		t.Errorf("no %s in:\n%s", want, res.Files["main.circuit.hcl"])
	}
	if want := `condition     = var.env_file == null || startswith(var.env_file, "/")`; !strings.Contains(string(res.Files["variables.tf"]), want) {
		t.Errorf("no %s in:\n%s", want, res.Files["variables.tf"])
	}
}
