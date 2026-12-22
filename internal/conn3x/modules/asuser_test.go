// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package modules

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The su fallback ends options before the user, so a user that starts
// with - can't become an option to su, which would then stay root.
func TestAsUserSuEndsOptions(t *testing.T) {
	line := AsUser("app", "id -un")
	if !strings.Contains(line, "su -- 'app' -c ") {
		t.Fatalf("su fallback doesn't pass -- before the user:\n%s", line)
	}
	if strings.Contains(line, "su 'app'") {
		t.Fatalf("su fallback still takes the user without --:\n%s", line)
	}
}

// ClearPythonEnv drops what the caller's environment says to pip and pipx,
// including a value spread over lines, and keeps everything else.
func TestClearPythonEnv(t *testing.T) {
	cmd := exec.Command("sh", "-c", ClearPythonEnv+"env")
	cmd.Env = append(os.Environ(),
		"PIPX_HOME=/tmp/elsewhere", "PIPX_BIN_DIR=/tmp/bin", "PIP_INDEX_URL=http://evil", "PIP_index_url=http://evil",
		"XDG_DATA_HOME=/tmp/x", "PYTHONPATH=/tmp/p", "VIRTUAL_ENV=/tmp/v", "PIPXY=kept", "KEEP=PIP_X=1\nPIP_Y=2",
		"PIP_Z=a\nPIPX_HOME=b",
	)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	env := "\n" + string(out)
	for _, gone := range []string{"PIPX_HOME=", "PIPX_BIN_DIR=", "PIP_INDEX_URL=", "PIP_index_url=", "XDG_DATA_HOME=", "PYTHONPATH=", "VIRTUAL_ENV=", "PIP_Z="} {
		if strings.Contains(env, "\n"+gone) {
			t.Errorf("%s still set", gone)
		}
	}
	for _, kept := range []string{"\nPIPXY=kept", "\nKEEP=PIP_X=1\nPIP_Y=2"} {
		if !strings.Contains(env, kept) {
			t.Errorf("%q dropped:\n%s", kept, out)
		}
	}
}
