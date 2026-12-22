// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// A template task whose src is a role default, so a caller can swap the
// template, renders the role's own template converted while the default
// keeps its value, and a validation turns away a Jinja template in its
// place, which Conn3x can't render.
func TestTemplateSrcFromDefault(t *testing.T) {
	// How it translates, not what the structural rule withholds (#2220).
	noFreeTextRule(t)
	const task = "template: {src: \"{{ x }}\", dest: /etc/app.conf, mode: \"0644\"}"
	for _, c := range []struct {
		name, defaults, vars, task, tmpl, review string
		want, not                                []string
	}{
		{name: "role default", defaults: "x: app.conf.j2\nport: \"22\"", task: task, tmpl: "port = {{ port }}\n",
			want: []string{
				`source      = var.x == "app.conf.j2" ? "${path.module}/templates/app.conf.tftpl" : var.x`,
				`condition     = var.x == "app.conf.j2" || endswith(var.x, ".tftpl")`,
				`leave it as \"app.conf.j2\" for the role's own, converted to templates/app.conf.tftpl`,
				"port = var.port",
			}},
		{name: "subdirectory", defaults: "x: etc/app.conf.j2", task: task, tmpl: "a\n",
			want: []string{`var.x == "etc/app.conf.j2" ? "${path.module}/templates/etc/app.conf.tftpl" : var.x`}},
		{name: "own template untranslatable", defaults: "x: app.conf.j2", task: task, tmpl: "{{ a | upper }}\n",
			review: "renders a template that uses a Jinja expression", not: []string{"endswith("}},
		{name: "own template missing", defaults: "x: other.j2", task: task, tmpl: "a\n",
			review: "other.j2 was not found in the role's templates/"},
		{name: "outside the role", defaults: "x: ../app.conf.j2", task: task, tmpl: "a\n",
			review: `src refers to "x", which isn't a role variable`},
		{name: "built from defaults", defaults: "y: app\nx: \"{{ y }}.conf.j2\"", task: task, tmpl: "a\n",
			review: `src refers to the role default "x", and the converter keeps a default`},
		{name: "under home", defaults: "x: ~/app.conf.j2", task: task, tmpl: "a\n",
			review: `src refers to "x", which isn't a role variable`},
		{name: "expression", defaults: "x: app.conf", task: "template: {src: \"{{ x }}.j2\", dest: /etc/app.conf}", tmpl: "a\n",
			review: `src refers to the role default "x", and the converter keeps a default`},
		{name: "set in vars", defaults: "x: nope.j2", vars: "x: app.conf.j2", task: task, tmpl: "a\n",
			want: []string{`source      = "${path.module}/templates/app.conf.tftpl"`}, not: []string{"endswith("}},
	} {
		files := map[string]string{
			"defaults/main.yml":         c.defaults + "\n",
			"tasks/main.yml":            "- name: t\n  " + c.task + "\n",
			"templates/app.conf.j2":     c.tmpl,
			"templates/etc/app.conf.j2": c.tmpl,
		}
		if c.vars != "" {
			files["vars/main.yml"] = c.vars + "\n"
		}
		res, err := ConvertRole(writeRole(t, files))
		if err != nil {
			t.Fatal(err)
		}
		hcl, vars := string(res.Files["main.circuit.hcl"]), string(res.Files["variables.tf"])
		for _, n := range c.not {
			if strings.Contains(hcl+vars, n) {
				t.Errorf("%s: has %q in\n%s\n%s", c.name, n, hcl, vars)
			}
		}
		if c.review != "" {
			if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, c.review) {
				t.Errorf("%s: review %+v, want %q", c.name, res.Review, c.review)
			}
			continue
		}
		if len(res.Review) != 0 {
			t.Errorf("%s: review %+v", c.name, res.Review)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(hcl+vars, w) {
				t.Errorf("%s: missing %q in\n%s\n%s", c.name, w, hcl, vars)
			}
		}
		if readme := string(res.Files["README.md"]); strings.Contains(readme, "names the template the role renders") != (c.name != "set in vars") {
			t.Errorf("%s: README note wrong in\n%s", c.name, readme)
		}
		if _, ok := res.Files["templates/app.conf.tftpl"]; !ok && c.name != "subdirectory" {
			t.Errorf("%s: no templates/app.conf.tftpl in %v", c.name, len(res.Files))
		}
	}
}

// A list default a template reads is carried only when the task converts,
// so a template that stays for review leaves no variable nobody reads.
func TestTemplateFailureCarriesNoList(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml":     "xs: []\n",
		"tasks/main.yml":        "- name: t\n  template: {src: app.conf.j2, dest: /etc/app.conf, mode: \"0644\"}\n",
		"templates/app.conf.j2": "{% for x in xs %}{{ x }}{% endfor %}\n{{ a | upper }}\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || strings.Contains(string(res.Files["variables.tf"]), `variable "xs"`) {
		t.Errorf("review %+v\n%s", res.Review, res.Files["variables.tf"])
	}
}
