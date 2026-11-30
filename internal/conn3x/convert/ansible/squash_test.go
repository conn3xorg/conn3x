// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// squash evens out the spacing between a when's tokens and keeps each
// quoted text as it was, reading quotes and escapes as Jinja's lexer does.
func TestSquashKeepsQuotedText(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"  x  ==\t'a  b'  ", `x == 'a  b'`, true},
		{"x == 'a\tb'", "x == 'a\tb'", true},
		{`x  ==  "a  b"`, `x == "a  b"`, true},
		{`x == 'it\'s  a' and  y`, `x == 'it\'s  a' and y`, true},
		{`x == "a \"  b"  or y`, `x == "a \"  b" or y`, true},
		{`x == 'a "  b'`, `x == 'a "  b'`, true},
		{"x == 'a\n  b'", "x == 'a\n  b'", true},
		{`x == 'a  b`, `x == 'a  b`, false},
		{`x == 'a  b\'`, `x == 'a  b\'`, false},
		{`x == "a'  b`, `x == "a'  b`, false},
	} {
		got, ok := squash(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("squash(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// A when's quoted text converts as written, as Ansible compares it: two
// spaces, a tab or a double-quoted text stay, a folded when reads as YAML
// folds it, a map default's key reads the same, and a quote left open,
// which Ansible refuses, stays for review. Each case was run against
// ansible-core 2.22.0, with the defaults below and with others that make
// every when false.
func TestWhenKeepsQuotedSpacing(t *testing.T) {
	dir := writeRole(t, map[string]string{
		"defaults/main.yml": "plain_mode: \"a  b\"\ntab_mode: \"a\\tb\"\nquote_mode: \"it's\"\nfold_mode: \"a b\"\nnet:\n  mode: \"a  b\"\n",
		"templates/t.j2":    "{% if plain_mode == 'a  b' %}yes{% endif %}\n",
		"tasks/main.yml": `- name: Read the mode.
  command: cat /etc/mode
  changed_when: false
  register: mode_out
- name: single
  file: {path: /tmp/qs1, state: directory}
  when: plain_mode == 'a  b'
- name: tab
  file: {path: /tmp/qs2, state: directory}
  when: "tab_mode == 'a\tb'"
- name: double
  file: {path: /tmp/qs3, state: directory}
  when: plain_mode == "a  b"
- name: escape
  file: {path: /tmp/qs4, state: directory}
  when: quote_mode == 'it\'s' and plain_mode == 'a  b'
- name: folded
  file: {path: /tmp/qs5, state: directory}
  when: >-
    fold_mode == 'a
    b'
- name: open
  file: {path: /tmp/qs6, state: directory}
  when: plain_mode == 'a  b
- name: probe
  file: {path: /tmp/qs7, state: directory}
  when: mode_out.stdout == 'a  b'
- name: tmpl
  template: {src: t.j2, dest: /tmp/qs8, mode: "0644"}
- name: map
  file: {path: /tmp/qs9, state: directory}
  when: net.mode == 'a  b'
`,
	})
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	main := string(res.Files["main.circuit.hcl"])
	for _, want := range []string{
		`when = var.plain_mode == "a  b"`,
		`when = var.tab_mode == "a\tb"`,
		`when = var.fold_mode == "a b"`,
		`when = nonsensitive(chomp(data.conn3x_command.mode_out[each.key].stdout) == "a  b")`,
		`if_1 = var.plain_mode == "a  b"`,
		`when = var.net.mode == "a  b"`,
		`Task "open" (tasks/main.yml line 22) leaves a quote open, which Jinja can't read.`,
		// Converting a text with an escape in it is left for later.
		`TODO(convert): Task "escape" (tasks/main.yml line 14)`,
	} {
		if !strings.Contains(main, want) {
			t.Errorf("no %s in:\n%s", want, main)
		}
	}
	if strings.Count(main, `== "a  b"`) != 5 || strings.Count(main, `"a b"`) != 1 {
		t.Errorf("a quoted text lost its spacing:\n%s", main)
	}
}
