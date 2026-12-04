// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// -a fills in {{ name }} from each host's variables, as ansible does
// (ansible-core 2.21.3 prints "lh hi" for the first command here): a host
// without the name fails on its own, anything other than a plain name stops
// the run before any host, and {% raw %} passes braces on (#1745).
func TestRunFillsInVariables(t *testing.T) {
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.ini")
	if err := os.WriteFile(inv, []byte("lh.example.com ansible_connection=local greeting=hi\nother ansible_connection=local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(pattern, module, args string) (string, string, int) {
		var out, errOut bytes.Buffer
		code := runRun(context.Background(), runOptions{inventory: inv, pattern: pattern, module: module, args: args, forks: 1}, &out, &errOut)
		return out.String(), errOut.String(), code
	}
	if out, errOut, code := run("lh.example.com", "", "echo {{ inventory_hostname_short }} {{greeting}} '{% raw %}{{.Names}}{% endraw %}'"); code != 0 || !strings.Contains(out, "  lh hi {{.Names}}\n") {
		t.Errorf("filled in: exit %d, %q, %q", code, out, errOut)
	}
	if out, _, code := run("all", "", "echo {{ greeting }}"); code != 2 || !strings.Contains(out, "lh.example.com | changed\n  hi\n") || !strings.Contains(out, "other | failed: greeting is undefined") {
		t.Errorf("undefined on one host: exit %d, %q", code, out)
	}
	for args, want := range map[string]string{
		"docker ps --format '{{.Names}}'": "{{.Names}} isn't a plain variable name",
		"echo {{ greeting | upper }}":     "isn't a plain variable name",
		"echo {% if x %}y{% endif %}":     "holds {%",
		"echo {# note #}":                 "holds {#",
	} {
		if out, errOut, code := run("all", "", args); code != 1 || out != "" || !strings.Contains(errOut, want) {
			t.Errorf("%q: exit %d, %q, %q, want %q", args, code, out, errOut, want)
		}
	}
	// A module's NAME=VALUE values too, with spaces inside the braces.
	target := filepath.Join(dir, "hi")
	if err := os.WriteFile(target, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, errOut, code := run("lh.example.com", "file", "path="+filepath.Join(dir, "{{ greeting }}")+" state=absent"); code != 0 {
		t.Errorf("module: exit %d, %q, %q", code, out, errOut)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("%s is still there: %v", target, err)
	}
}

// {{ name | quote }} quotes the value for the host's shell, as Ansible's
// quote filter (Python's shlex.quote) does: a value with a ; or a space
// stays one word (ansible-core 2.21.3 prints a b; c'd for the first case).
func TestRunQuoteFilter(t *testing.T) {
	for in, want := range map[string]string{
		"": "''", "plain": "plain", "a/b.c-1@x": "a/b.c-1@x", "a b; c'd": `'a b; c'"'"'d'`,
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %s, want %s", in, got, want)
		}
	}
	dir := t.TempDir()
	inv := filepath.Join(dir, "inventory.ini")
	if err := os.WriteFile(inv, []byte("lh ansible_connection=local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	o := runOptions{inventory: inv, pattern: "lh", args: "printf '%s|' {{ x | quote }}", forks: 1, extraVars: []string{"x=\"a b; c'd\""}}
	if code := runRun(context.Background(), o, &out, &errOut); code != 0 || !strings.Contains(out.String(), "  a b; c'd|") {
		t.Errorf("exit %d, %q, %q", code, out.String(), errOut.String())
	}
}
