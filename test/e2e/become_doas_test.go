// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

type doasVars struct {
	Port, KeyFile, KnownHosts, Content string
}

// TestBecomeDoas applies a step as root through OpenDoas, with a nopass
// rule and no sudo rule for the login, through the shell and the agent.
// A rule that needs a password is refused with the fix named (#1961).
func TestBecomeDoas(t *testing.T) {
	h := startHost(t, "debian13")
	addDeploy(h, "", "")
	h.exec("", "sh", "-c", tryInstall+`try_install 'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends opendoas' >/tmp/install.log 2>&1 || { echo "install failed or hung: $?"; tail -n 20 /tmp/install.log; exit 1; }
rm /etc/sudoers.d/deploy
echo 'permit nopass deploy as root' > /etc/doas.conf && chmod 400 /etc/doas.conf`)

	for _, agent := range []string{"off", "require"} {
		w := newWorkdir(t, "become_doas")
		w.env = append(w.env, "CONN3X_AGENT="+agent)
		w.writeAs("main.circuit.hcl", doasVars{h.port, h.keyFile, h.knownHosts, "agent " + agent})
		w.mustConn3x("init", "-no-color")
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		if got := h.exec("", "stat", "-c", "%U %n", "/etc/conn3x-doas"); got != "root /etc/conn3x-doas\n" {
			t.Fatalf("agent %s: %q", agent, got)
		}
		if got := h.exec("", "cat", "/etc/conn3x-doas"); got != "agent "+agent+"\n" {
			t.Fatalf("agent %s: content %q", agent, got)
		}
	}

	h.exec("", "sh", "-c", "echo 'permit deploy as root' > /etc/doas.conf")
	w := newWorkdir(t, "become_doas")
	w.writeAs("main.circuit.hcl", doasVars{h.port, h.keyFile, h.knownHosts, "refused"})
	w.mustConn3x("init", "-no-color")
	out, code := w.conn3x("apply", "-auto-approve", "-no-color")
	if code == 0 || !strings.Contains(out, "permit nopass") {
		t.Fatalf("a rule without nopass: exit %d\n%s", code, out)
	}
}
