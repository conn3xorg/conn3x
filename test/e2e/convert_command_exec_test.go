// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A converted command task runs the program from PATH, as Ansible's
// command module does, not /bin/sh's builtin. On Debian /bin/sh is dash,
// whose echo reads \n as a newline; GNU echo prints it as written.
func TestConvertRoleCommandExec(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	role := filepath.Join(filepath.Dir(here), "testdata", "convert_command_exec", "role", "cmdexec")
	h := startHost(t, "debian13")
	if got := h.exec("", "readlink", "/bin/sh"); got != "dash\n" {
		t.Fatalf("/bin/sh is %q, want dash", got)
	}
	w := newWorkdir(t, "convert_command_exec")
	if out, code := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-cmdexec"); code != 0 || !strings.Contains(out, "Converted all 3 tasks.") {
		t.Fatalf("convert exited %d:\n%s", code, out)
	}
	type vars struct{ Port, Key, KnownHosts string }
	w.write(vars{h.port, h.keyFile, h.knownHosts})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")

	raw, err := os.ReadFile(filepath.Join(w.dir, "terraform.tfstate"))
	if err != nil {
		t.Fatal(err)
	}
	var state struct {
		Resources []struct {
			Instances []struct {
				Attributes struct{ Command, Stdout string } `json:"attributes"`
			} `json:"instances"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range state.Resources {
		for _, i := range r.Instances {
			got[i.Attributes.Command] = i.Attributes.Stdout
		}
	}
	for cmd, want := range map[string]string{
		`exec echo 'a\nb'`:   `a\nb` + "\n",
		`exec 'echo' 'c\td'`: `c\td` + "\n",
	} {
		if got[cmd] != want {
			t.Errorf("%s printed %q, want %q, as Ansible's command module does", cmd, got[cmd], want)
		}
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("second plan:\n%s", out)
	}
}
