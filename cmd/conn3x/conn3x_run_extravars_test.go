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

// -e reads as Ansible's load_extra_vars reads it: NAME=VALUE pairs, @FILE
// of YAML or JSON, or a JSON object, a later one winning (#1746).
func TestRunExtraVars(t *testing.T) {
	dir := t.TempDir()
	file := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	got, err := extraVars([]string{"ansible_user=bob a='x y'", "@" + file("v.yml", "ansible_port: 2222\nb: two\n"), `{"b": "json", "c": true}`, "a=last"})
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"ansible_user": "bob", "ansible_port": "2222", "a": "last", "b": "json", "c": "true"} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q (all: %v)", k, got[k], want, got)
		}
	}
	for opt, want := range map[string]string{
		"novalue":                        `"novalue" isn't NAME=VALUE`,
		"./v.yml":                        "starts with @",
		`{"list": [1, 2]}`:               "list isn't a single value",
		"[1, 2]":                         "isn't a mapping of variables",
		"@" + filepath.Join(dir, "nope"): "no such file",
	} {
		if _, err := extraVars([]string{opt}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", opt, err, want)
		}
	}

	// Above the inventory, where -user isn't: ansible -u loses to
	// ansible_user, -e wins (ansible-core 2.21.3). A task shows what the
	// host's variables hold once -e is laid over them.
	inv := file("u.ini", "[web]\nweb1 ansible_connection=local ansible_user=alice\n")
	task := file("t.task.hcl", "task \"t\" {\n  step \"s\" {\n    command {\n      command = \"echo user=${host.vars.ansible_user}\"\n    }\n  }\n}\n")
	for _, c := range []struct {
		extra []string
		want  string
	}{{nil, "user=alice"}, {[]string{"ansible_user=bob"}, "user=bob"}} {
		var out, errOut bytes.Buffer
		o := runOptions{inventory: inv, pattern: "all", task: task, user: "carol", forks: 1, extraVars: c.extra}
		if code := runRun(context.Background(), o, &out, &errOut); code != 0 || !strings.Contains(out.String(), c.want) {
			t.Errorf("-e %v: exit %d, %q, %q", c.extra, code, out.String(), errOut.String())
		}
	}
	// And through runRun, with a bad -e stopping before any host.
	var out, errOut bytes.Buffer
	if code := runRun(context.Background(), runOptions{inventory: inv, pattern: "all", args: "true", forks: 1, extraVars: []string{"novalue"}}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "isn't NAME=VALUE") {
		t.Errorf("bad -e: exit %d, %q", code, errOut.String())
	}
	if got := runFlagHint("e"); got != "" {
		t.Errorf("-e is a flag now, yet has a hint: %q", got)
	}
}
