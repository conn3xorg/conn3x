// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// A task's when on sameas true or false of a bool default, or on the
// string test of a text or list default, converts. sameas on anything
// else, or string on a number, stays for review.
func TestRoleTypeWhen(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "panic: false\nlisten: 127.0.0.1\nips: [10.0.0.1]\nword: 'yes'\nport: 11211\nhalf: 1.5\n",
		"tasks/main.yml": `- name: Panic
  file: { path: /etc/a, state: directory }
  when: panic is sameas true
- name: Calm
  file: { path: /etc/b, state: directory }
  when: panic is not sameas(False)
- name: Text
  file: { path: /etc/c, state: directory }
  when: listen is string and ips is not string
- name: Word
  file: { path: /etc/d, state: directory }
  when: word is sameas true
- name: None
  file: { path: /etc/e, state: directory }
  when: panic is sameas none
- name: Number
  file: { path: /etc/f, state: directory }
  when: port is string
- name: Float
  file: { path: /etc/g, state: directory }
  when: half is string
`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 3 || len(res.Review) != 4 {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
	main := string(res.Files["main.circuit.hcl"])
	for _, want := range []string{"when = var.panic\n", "when = var.panic\n", "when = (true) && (true)\n"} {
		if !strings.Contains(main, want) {
			t.Errorf("no %q in\n%s", want, main)
		}
	}
	if strings.Count(main, "when = var.panic\n") != 2 {
		t.Errorf("want two whens on var.panic in\n%s", main)
	}
}

// An if a test settles now keeps only the branches that can run. Jinja
// still compiles the others, so they take only plain forms.
func TestTemplateTypeBranches(t *testing.T) {
	defaults := "listen: 127.0.0.1\nips: [a, b]\nflag: true\nname: web\nmade: \"{{ name }}\"\n"
	for _, c := range []struct{ tmpl, want string }{
		{"{% if listen is string %}{{ listen }}{% else %}{{ listen | join(' ') }}{% endif %}\n", "uses {{ listen | join(' ') }} in a branch that never runs"},
		{"{% if listen is string %}x{% else %}{% if flag %}y{% endif %}{% endif %}\n", "uses {% if flag %} in a branch that never runs"},
		{"{% if ips is string %}{% block b %}{% endblock %}{% endif %}\n", "uses {% block b %} in a branch that never runs"},
		{"{% if made is string %}x{% endif %}\n", `tests "made is string" in an if`},
		{"{% if name is sameas true %}x{% endif %}\n", `tests "name is sameas true" in an if`},
		{"{% if flag is sameas 1 %}x{% endif %}\n", `tests "flag is sameas 1" in an if`},
	} {
		got, out := templateReason(t, defaults, c.tmpl)
		if !strings.Contains(got, redactedText(c.want)) {
			t.Errorf("%q: reason %q, want %q (template %q)", c.tmpl, got, c.want, out)
		}
	}
	for tmpl, want := range map[string]string{
		"{% if ips is string %}{{ ips }}{% elif flag %}{% for i in ips %}{{ i }}{% endfor %}{% else %}z{% endif %}\nend\n": "%{ if flag ~}\n%{ for i in ips ~}\n${i}%{ endfor ~}\n%{ else ~}\nz%{ endif ~}\nend\n",
		"{% if listen is not string %}{% for i in listen %}{{ i }}{% endfor %}{% endif %}x\n":                              "x\n",
		"{% if ips is string %}a{% else %}{{ ips | length }}b{% endif %}\n":                                                "",
	} {
		got, out := templateReason(t, defaults, tmpl)
		if want == "" {
			if !strings.Contains(got, "{{ ips | length }}") {
				t.Errorf("%q: reason %q, template %q", tmpl, got, out)
			}
			continue
		}
		if got != "" || out != want {
			t.Errorf("%q: reason %q, template\n%q\nwant\n%q", tmpl, got, out, want)
		}
	}
}
