// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A command task's line starts with exec, after any cd for chdir, so sh
// runs the program from PATH as Ansible's command module does, never its
// own builtin. A shell task runs through a shell in Ansible too, so it
// keeps the builtin.
func TestCommandExecsProgram(t *testing.T) {
	for task, want := range map[string]string{
		`command: echo 'a\nb'` + "\n      args: { creates: /x }":     `command = "exec echo 'a\\nb'"`,
		"command: { cmd: printf x, chdir: /srv, creates: /x }":       `command = "cd '/srv' && exec printf x"`,
		"command: { argv: [kill, -0, '1'], creates: /x }":            `command = "exec 'kill' '-0' '1'"`,
		"command: { argv: [pwd], chdir: /srv, creates: /x }":         `command = "cd '/srv' && exec 'pwd'"`,
		"command: cd /tmp\n      args: { creates: /x }":              `command = "exec cd /tmp"`,
		"command: if true\n      args: { creates: /x }":              `command = "exec 'if' true"`,
		`shell: echo 'a\nb'` + "\n      args: { creates: /x }":       `command = "echo 'a\\nb'"`,
		"shell: { argv: [echo, x], creates: /x }":                    `command = "'echo' 'x'"`,
		"shell: { cmd: echo x, executable: /bin/bash, creates: /x }": `command = "'/bin/bash' -c 'echo x'"`,
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 1 || len(res.Review) != 0 || !strings.Contains(string(res.HCL), want+"\n") {
			t.Errorf("%s: converted %d, review %+v, want %s in:\n%s", task, res.Converted, res.Review, want, res.HCL)
		}
	}
}

// exec runs the echo on PATH, not sh's builtin, whatever /bin/sh is here.
func TestCommandExecSkipsBuiltin(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "echo"), []byte("#!/bin/sh\nprintf 'binary %s' \"$*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", "exec echo hi")
	cmd.Env = []string{"PATH=" + dir}
	out, err := cmd.Output()
	if err != nil || string(out) != "binary hi" {
		t.Fatalf("got %q, %v; want the echo on PATH", out, err)
	}
}
