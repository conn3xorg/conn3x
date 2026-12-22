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

// WithoutCallerPythonEnv drops what the caller's environment says to pip
// and pipx about where things go, keeps the index settings in any spelling
// pip reads, and keeps everything else, including a value spread over
// lines. Names that aren't shell names are dropped too, which unset can't
// do under bash as sh or busybox. It runs under every sh it can find.
func TestWithoutCallerPythonEnv(t *testing.T) {
	environ := append(os.Environ(),
		"PIPX_HOME=/tmp/elsewhere", "PIPX_BIN_DIR=/tmp/bin", "PIP_CONFIG_FILE=/tmp/pip.conf", "PIP_TARGET=/tmp/t",
		"PIP_CACHE-DIR=/tmp/c", "PIP_cache_dir=/tmp/c", "PIP_A B=1", "PIP_*=1",
		"PIP_INDEX_URL=https://mirror/simple", "PIP_index-url=https://mirror/simple", "PIP_--trusted_host=mirror",
		"PIP_EXTRA_INDEX_URL=https://m2", "PIP_FIND_LINKS=/w", "PIP_NO_INDEX=1", "PIP_CERT=/c", "PIP_CLIENT_CERT=/cc", "PIP_PROXY=http://p",
		"XDG_DATA_HOME=/tmp/x", "XDG_CONFIG_DIRS=/tmp/x", "PYTHONPATH=/tmp/p", "VIRTUAL_ENV=/tmp/v",
		"PIPXY=kept", "B=kept", "KEEP=PIP_X=1\nPIP_Y=2", "PIP_Z=a\nB=dropped?",
	)
	shells := [][]string{{"sh"}}
	for _, s := range []string{"dash", "bash", "busybox"} {
		if _, err := exec.LookPath(s); err == nil {
			shells = append(shells, []string{s})
		}
	}
	for i := range shells {
		if shells[i][0] == "busybox" {
			shells[i] = append(shells[i], "sh")
		}
	}
	for _, shell := range shells {
		run := func(script string) string {
			t.Helper()
			cmd := exec.Command(shell[0], append(shell[1:], "-c", script)...)
			cmd.Env = environ
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("%s: %v", shell, err)
			}
			return "\n" + string(out)
		}
		// dash drops names that aren't shell names itself, and the script
		// runs again under the host's sh, so only what sh passes on can be
		// kept.
		before, env := run("exec sh -c env"), run(WithoutCallerPythonEnv("env"))
		for _, gone := range []string{"PIPX_HOME=", "PIPX_BIN_DIR=", "PIP_CONFIG_FILE=", "PIP_TARGET=", "PIP_CACHE-DIR=", "PIP_cache_dir=", "PIP_A B=", "PIP_*=",
			"XDG_DATA_HOME=", "XDG_CONFIG_DIRS=", "PYTHONPATH=", "VIRTUAL_ENV=", "PIP_Z="} {
			if strings.Contains(env, "\n"+gone) {
				t.Errorf("%s: %s still set", shell, gone)
			}
		}
		for _, kept := range []string{"PIP_INDEX_URL=https://mirror/simple", "PIP_index-url=https://mirror/simple", "PIP_--trusted_host=mirror",
			"PIP_EXTRA_INDEX_URL=", "PIP_FIND_LINKS=", "PIP_NO_INDEX=", "PIP_CERT=", "PIP_CLIENT_CERT=", "PIP_PROXY=",
			"PIPXY=kept", "B=kept", "KEEP=PIP_X=1\nPIP_Y=2"} {
			if strings.Contains(before, "\n"+kept) && !strings.Contains(env, "\n"+kept) {
				t.Errorf("%s: %q dropped:\n%s", shell, kept, env)
			}
		}
		// bash as sh passes the odd names on, so the test proves something.
		if shell[0] == "bash" && !strings.Contains(run("env"), "\nPIP_CACHE-DIR=") {
			t.Error("bash didn't pass PIP_CACHE-DIR on, so nothing was tested")
		}
	}
}
