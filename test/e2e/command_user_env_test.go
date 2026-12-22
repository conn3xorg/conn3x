// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

// A command run as another user starts from a clean environment: the
// caller's loader, OpenSSL, git, build and temp variables don't reach it,
// PATH is the safe default, the proxy passes, and the step's own
// environment arrives.
func TestCommandUserEnvironment(t *testing.T) {
	h := startHost(t, "ubuntu2404")
	h.exec("", "sh", "-c", "useradd -m app && mkdir -p /tmp/callertmp")
	h.exec("", "sh", "-c", `printf '%s\n' 'UsePAM no' "SetEnv LD_PRELOAD=$(ls /usr/lib/*/libm.so.6 | head -1) LD_LIBRARY_PATH=/tmp/l OPENSSL_CONF=/tmp/o.cnf GIT_SSH_COMMAND=/tmp/x CC=/tmp/cc MAKEFLAGS=-j1 TMPDIR=/tmp/callertmp STEP_VAR=caller http_proxy=http://proxy.invalid:3128 PATH=/tmp/evil:/usr/sbin:/usr/bin:/sbin:/bin" > /etc/ssh/sshd_config.d/00-conn3x-test.conf && systemctl restart ssh`)

	w := newWorkdir(t, "command-user-env")
	w.writeAs("main.circuit.hcl", commandEnvVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	env := "\n" + h.exec("", "cat", "/tmp/user-env")
	for _, gone := range []string{"LD_PRELOAD=", "LD_LIBRARY_PATH=", "OPENSSL_CONF=", "GIT_SSH_COMMAND=", "CC=", "MAKEFLAGS=", "TMPDIR=", "STEP_VAR=caller", "/tmp/evil"} {
		if strings.Contains(env, "\n"+gone) || (gone == "/tmp/evil" && strings.Contains(env, gone)) {
			t.Errorf("%s reached the user's run:\n%s", gone, env)
		}
	}
	for _, want := range []string{"USER=app", "HOME=/home/app", "STEP_VAR=declared value", "http_proxy=http://proxy.invalid:3128",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\n"} {
		if !strings.Contains(env, "\n"+want) {
			t.Errorf("no %s in the user's run:\n%s", want, env)
		}
	}
	// The caller's own run had them, so their absence proves something.
	caller := "\n" + h.exec("", "cat", "/tmp/caller-env")
	for _, had := range []string{"LD_PRELOAD=", "OPENSSL_CONF=", "GIT_SSH_COMMAND=", "CC=", "TMPDIR="} {
		if !strings.Contains(caller, "\n"+had) {
			t.Errorf("the caller's run had no %s, so nothing was tested:\n%s", had, caller)
		}
	}
	if out := h.exec("", "stat", "-c", "%U", "/tmp/user-env"); strings.TrimSpace(out) != "app" {
		t.Fatalf("not run as app: %q", out)
	}
}
