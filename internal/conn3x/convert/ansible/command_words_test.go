// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"encoding/json"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// shlexSplit reads a line as Python's shlex.split does: quotes and
// backslashes as POSIX mode reads them, # as plain text, and its errors.
func TestShlexSplit(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []string
		why  string
	}{
		{in: "a  b\tc\r\nd", want: []string{"a", "b", "c", "d"}},
		{in: `a "b c" 'd e'`, want: []string{"a", "b c", "d e"}},
		{in: `'' "" x`, want: []string{"", "", "x"}},
		{in: `a"b"'c'd`, want: []string{"abcd"}},
		{in: `a\ b \'c\" \\`, want: []string{"a b", `'c"`, `\`}},
		{in: `"a\"b\\c\d\$"`, want: []string{`a"b\c\d\$`}},
		{in: `'a\b\'`, want: []string{`a\b\`}},
		{in: "# not a comment ;|&", want: []string{"#", "not", "a", "comment", ";|&"}},
		{in: "a\\\nb", want: []string{"a\nb"}},
		{in: "", want: nil},
		{in: `"open`, why: "No closing quotation"},
		{in: `'open`, why: "No closing quotation"},
		{in: `end\`, why: "No escaped character"},
	} {
		words, why := shlexSplit(c.in)
		if c.why != "" {
			if !strings.Contains(why, c.why) {
				t.Errorf("%q: why %q, want %q", c.in, why, c.why)
			}
			continue
		}
		var got []string
		for _, w := range words {
			got = append(got, string(w.text))
		}
		if why != "" || strings.Join(got, "\x01") != strings.Join(c.want, "\x01") || len(got) != len(c.want) {
			t.Errorf("%q: got %q (%s), want %q", c.in, got, why, c.want)
		}
	}
}

// The program, the first word, is quoted where sh would read it as a
// reserved word or a variable assignment; a later k=v is plain.
func TestCommandWordsFirstWord(t *testing.T) {
	for cmd, want := range map[string]string{
		"FOO=bar make":    `'FOO=bar' make`,
		"if true":         `'if' true`,
		"coproc cat":      `'coproc' cat`,
		"make DESTDIR=/x": `make DESTDIR=/x`,
		"make if":         `make if`,
		`'' x`:            `'' x`,
		`a'b c'd "e"`:     `'ab cd' e`,
		`"it's" ok`:       `'it'\''s' ok`,
	} {
		got, why := (&input{mod: "command", args: map[string]*yaml.Node{}, used: map[string]bool{}}).commandWordsLine(cmd)
		if why != "" || got != want {
			t.Errorf("%q: got %q (%s), want %q", cmd, got, why, want)
		}
	}
}

// A role default in a command keeps Ansible's argv: quoted when the plan has
// its value, with the validations that make Ansible's split of the line
// the same, whatever the caller sets it to.
func TestCommandWordsRoleDefault(t *testing.T) {
	r := func(v string) string { return `${replace(var.` + v + `, "'", "'\\''")}` }
	for _, c := range []struct {
		task, cmd string
		rules     []string
		not       []string
	}{
		{"mv /tmp/a {{ dest }}", "mv /tmp/a '" + r("dest") + "'", []string{"cmdnul", "cmdvars", "cmdtilde", "cmdword", "cmdset"}, nil},
		{"tool --out={{ dest }}.bak", "tool '--out=" + r("dest") + ".bak'", []string{"cmdnul", "cmdvars", "cmdword"}, []string{"cmdtilde", "cmdset"}},
		{`openssl -subj "/CN={{ subj }}"`, "openssl -subj '/CN=" + r("subj") + "'", []string{"cmdnul", "cmdvars", "cmddq"}, []string{"cmdword", "cmdset"}},
		{`echo '{{ subj }}'`, "echo '" + r("subj") + "'", []string{"cmdnul", "cmdvars", "cmdtilde", "cmdsq"}, []string{"cmdword", "cmdset"}},
		{`echo '$x{{ subj }}'`, "", nil, nil},
		{"echo {{ subj }}", "", nil, nil},
	} {
		yml := "- command: " + yamlQuote(c.task) + "\n  args: { creates: /x }\n"
		res, err := ConvertRole(writeRole(t, map[string]string{"tasks/main.yml": yml, "defaults/main.yml": "dest: /usr/local/bin/x\nsubj: my host\n"}))
		if err != nil {
			t.Fatal(err)
		}
		if c.cmd == "" {
			if len(res.Review) != 1 {
				t.Errorf("%s: want a review, got %+v", c.task, res.Review)
			}
			continue
		}
		hclText, vars := string(res.Files["main.circuit.hcl"]), string(res.Files["variables.tf"])
		if len(res.Review) != 0 || !strings.Contains(hclText, "command = \"exec "+c.cmd+"\"") {
			t.Errorf("%s: review %+v, want command %s in:\n%s", c.task, res.Review, c.cmd, hclText)
		}
		name := "dest"
		if strings.Contains(c.task, "subj") {
			name = "subj"
		}
		for _, rule := range c.rules {
			if want := strings.ReplaceAll(cmdRules[rule][0], "%s", "var."+name); !strings.Contains(vars, want) {
				t.Errorf("%s: want validation %s:\n%s", c.task, want, vars)
			}
		}
		for _, rule := range c.not {
			if no := strings.ReplaceAll(cmdRules[rule][0], "%s", "var."+name); strings.Contains(vars, no) {
				t.Errorf("%s: don't want validation %s:\n%s", c.task, no, vars)
			}
		}
	}
}

// What stays of a command with a role default, each with its reason.
func TestCommandWordsRoleDefaultStays(t *testing.T) {
	for _, c := range []struct{ defaults, task, want string }{
		// A command line is free text, so the value is withheld and the
		// reason doesn't quote it (#2220, the structural rule).
		{"opts: ''\n", "kubeadm init {{ opts }}", `Ansible's command module would leave the argument out`},
		{"opts: '--a --b'\n", "kubeadm init {{ opts }}", "would split it into other arguments"},
		{"opts: a\"b\n", `x "{{ opts }}"`, "end or escape the double quotes"},
		{"opts: \"a'b\"\n", `x '{{ opts }}'`, "end the single quotes"},
		{"opts: '$HOME'\n", "x {{ opts }}", "expand its $"},
		{"opts: '~/x'\n", "x {{ opts }}", "expand its ~"},
		{"opts: x\n", "x $HOME{{ opts }}", "has a $ in an argument"},
		{"opts: x\n", "x ${{ opts }}", "has a $ in an argument"},
		{"opts: x\n", `x \{{ opts }}`, "has a backslash before a variable"},
		{"port: 8080\n", "x {{ port }}", `number role default "port"`},
		{"dir: /opt\nopts: \"{{ dir }}/x\"\n", "x {{ opts }}", "built from other defaults"},
		{"on: true\n", "x {{ on }}", "prints the true-or-false role default"},
	} {
		res, err := ConvertRole(writeRole(t, map[string]string{"tasks/main.yml": "- command: " + yamlQuote(c.task) + "\n  args: { creates: /x }\n", "defaults/main.yml": c.defaults}))
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, c.want) {
			t.Errorf("%s with %s: want one review with %q, got %+v", c.task, c.defaults, c.want, res.Review)
		}
	}
}

// printArgs is sh running line with a function in place of its program,
// and without a step's exec, which would look the function up on PATH, so
// it prints the argv the program would get, each argument ended by NUL.
func printArgs(t *testing.T, line string) []byte {
	t.Helper()
	out, err := exec.Command("sh", "-c", `f() { printf '%s\0' "$@"; }; f `+strings.TrimPrefix(line, "exec ")).Output()
	if err != nil {
		t.Fatalf("sh -c %q: %v", line, err)
	}
	return out
}

// A caller's value holding ', ; and a command substitution, or the same in
// the task's own text, is one argument to the program and runs nothing.
func TestCommandWordsInjection(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	pwned := filepath.Join(dir, "pwned")
	evil := "'; touch " + pwned + "; '"
	res, err := ConvertRole(writeRole(t, map[string]string{
		"tasks/main.yml": "- command: " + yamlQuote(`printf "{{ a }}" '{{ a }}' x{{ a }}`) + "\n  args: { creates: /x }\n" +
			"- command: " + yamlQuote(`printf "`+evil+`" '$(touch `+pwned+`)' "`+"`touch "+pwned+"`"+`"`) + "\n  args: { creates: /y }\n",
		"defaults/main.yml": "a: x\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 0 {
		t.Fatalf("review %+v", res.Review)
	}
	f, diags := hclsyntax.ParseConfig(res.Files["main.circuit.hcl"], "main.circuit.hcl", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	var exprs []hcl.Expression
	for _, b := range f.Body.(*hclsyntax.Body).Blocks {
		for _, s := range b.Body.Blocks {
			for _, c := range s.Body.Blocks {
				if a := c.Body.Attributes["command"]; a != nil {
					exprs = append(exprs, a.Expr)
				}
			}
		}
	}
	if len(exprs) != 2 {
		t.Fatalf("want two commands:\n%s", res.Files["main.circuit.hcl"])
	}
	for i, c := range []struct {
		val  string
		want []string
	}{
		// The value goes in double quotes, single quotes and bare. Each
		// is one argument; the validations allow the value only where
		// Ansible reads it as written, in the double quotes.
		{evil, []string{"printf", evil, evil, "x" + evil}},
		{"", []string{"printf", evil, "$(touch " + pwned + ")", "`touch " + pwned + "`"}},
	} {
		ctx := &hcl.EvalContext{
			Variables: map[string]cty.Value{"var": cty.ObjectVal(map[string]cty.Value{"a": cty.StringVal(c.val)})},
			Functions: map[string]function.Function{"replace": funcs.ReplaceFunc},
		}
		line, diags := exprs[i].Value(ctx)
		if diags.HasErrors() {
			t.Fatal(diags)
		}
		if got, want := printArgs(t, line.AsString()), []byte(strings.Join(c.want, "\x00")+"\x00"); !bytes.Equal(got, want) {
			t.Errorf("%s: argv %q, want %q", line.AsString(), got, want)
		}
	}
	vars := string(res.Files["variables.tf"])
	for _, want := range []string{`!can(regex("[\"\\\\]", var.a))`, `!strcontains(var.a, "'")`, `!can(regex("[ \\t\\r\\n'\"\\\\]", var.a))`} {
		if !strings.Contains(vars, want) {
			t.Errorf("want validation %s:\n%s", want, vars)
		}
	}
	if _, err := os.Stat(pwned); err == nil {
		t.Fatal("a command ran: " + pwned + " exists")
	}
}

// Generated command lines give the program the same argv in a command step
// as Ansible's shlex.split gives it, byte for byte, and only a line Python
// can't split, or with an argument expandvars or expanduser would change,
// stays for review.
func TestCommandWordsMatchShlex(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	pieces := []string{"a", "b", "z9", " ", "  ", "\t", "\n", "\r", "'", `"`, `\`, "$", "$X", "${X}", "$1", "~", "~/", "#", ";", "|", "&", ">", "<", "*", "?", "[", "]", "(", ")", "{", "}", "`", "=", "-", "é", "!", "%", ",", ":", "@", "+", "if", "do",
		`"a\b"`, `"\\"`, `"\""`, `"\$"`, `"\'"`, `'\'`, `"x y"`, `'a b'`, `"'"`, `'"'`, `\"`, `\'`, `\\`, `\ `}
	rng := rand.New(rand.NewSource(1))
	lines := make([]string, 1000)
	for i := range lines {
		var b strings.Builder
		b.WriteString("p ")
		for n := 1 + rng.Intn(12); n > 0; n-- {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}
		lines[i] = b.String()
	}
	in, _ := json.Marshal(lines)
	cmd := exec.Command(py, "-I", "-c", `import json, shlex, sys
out = []
for s in json.load(sys.stdin):
    try:
        out.append(shlex.split(s))
    except ValueError:
        out.append(None)
json.dump(out, sys.stdout)`)
	cmd.Stdin = bytes.NewReader(in)
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var want [][]string
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	converted, refused := 0, 0
	for i, s := range lines {
		got, why := (&input{mod: "command", args: map[string]*yaml.Node{}, used: map[string]bool{}}).commandWordsLine(s)
		expands := want[i] == nil
		for _, w := range want[i] {
			expands = expands || expandsInArgv(w)
		}
		switch {
		case expands && why == "":
			t.Errorf("%q: converted to %q, but Python gives %q, which Ansible would refuse or expand", s, got, want[i])
		case !expands && why != "":
			t.Errorf("%q: %s, but Python gives %q", s, why, want[i])
		case why == "":
			converted++
			if g, w := printArgs(t, got), []byte(strings.Join(want[i], "\x00")+"\x00"); !bytes.Equal(g, w) {
				t.Errorf("%q: sh gives %q from %q, Python %q", s, g, got, w)
			}
		default:
			refused++
		}
	}
	t.Logf("%d lines converted with the same argv, %d refused as Ansible would split or expand them", converted, refused)
}
