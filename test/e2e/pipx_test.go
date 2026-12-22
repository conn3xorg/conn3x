// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"encoding/json"
	"strings"
	"testing"
)

type pipxVars struct{ Port, KeyFile, KnownHosts, State, Version string }

// pipxVersion is the version of name pipx has installed for user, or "".
func pipxVersion(t *testing.T, h *host, user, name string) string {
	t.Helper()
	out := h.exec("", "runuser", "-u", user, "--", "sh", "-c", "cd / && HOME=$(getent passwd $(id -u) | cut -d: -f6) pipx list --json 2>/dev/null")
	var list struct {
		Venvs map[string]struct {
			Metadata struct {
				MainPackage struct {
					Package        string `json:"package"`
					PackageVersion string `json:"package_version"`
				} `json:"main_package"`
			} `json:"metadata"`
		} `json:"venvs"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatalf("pipx list for %s: %v\n%s", user, err, out)
	}
	for _, v := range list.Venvs {
		if v.Metadata.MainPackage.Package == name {
			return v.Metadata.MainPackage.PackageVersion
		}
	}
	return ""
}

func TestPipx(t *testing.T) {
	h := startHost(t, "ubuntu2404")
	h.exec("", "useradd", "-m", "py")
	w := newWorkdir(t, "pipx")
	plan := func(when string) {
		t.Helper()
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("plan %s is not empty:\n%s", when, out)
		}
	}
	w.writeAs("main.circuit.hcl", pipxVars{h.port, h.keyFile, h.knownHosts, "present", "6.0"})
	w.mustConn3x("init", "-no-color")

	// Without pipx, the step says which package to add.
	if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code == 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), "put a package step for pipx first") {
		t.Fatalf("apply without pipx exited %d:\n%s", code, out)
	}
	h.exec("", "sh", "-c", "apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q pipx")

	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := pipxVersion(t, h, "root", "cowsay"); got != "6.0" {
		t.Fatalf("root's cowsay = %q", got)
	}
	if got := pipxVersion(t, h, "py", "cowsay"); got == "" {
		t.Fatal("py has no cowsay")
	}
	// What a step installs as a user belongs to them, not to root.
	if out := h.exec("", "find", "/home/py/.local", "!", "-user", "py"); out != "" {
		t.Fatalf("not the user's:\n%s", out)
	}
	plan("after apply")

	// latest upgrades past the old pin, then settles.
	w.writeAs("main.circuit.hcl", pipxVars{h.port, h.keyFile, h.knownHosts, "latest", ""})
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := pipxVersion(t, h, "root", "cowsay"); got == "" || got == "6.0" {
		t.Fatalf("root's cowsay after latest = %q", got)
	}
	plan("after latest")

	// Leaving state out means present, not the latest it was. It keeps
	// the upgrade, and settles.
	w.writeAs("main.circuit.hcl", pipxVars{h.port, h.keyFile, h.knownHosts, "", ""})
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, `"latest" -> "present"`) {
		t.Fatalf("leaving state out after latest should plan present:\n%s", out)
	}
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	plan("after leaving state out")

	// Writing out the default changes nothing.
	w.writeAs("main.circuit.hcl", pipxVars{h.port, h.keyFile, h.knownHosts, "present", ""})
	plan("after writing state = present")

	// A pin goes back down a version.
	w.writeAs("main.circuit.hcl", pipxVars{h.port, h.keyFile, h.knownHosts, "present", "6.0"})
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := pipxVersion(t, h, "root", "cowsay"); got != "6.0" {
		t.Fatalf("root's cowsay after pinning back = %q", got)
	}

	// Someone upgrades it by hand, and drift sees it.
	h.exec("", "sh", "-c", "cd / && pipx upgrade cowsay")
	if out, code := w.conn3x("drift", "-no-color"); code != 2 || !strings.Contains(out, `conn3x_pipx.py__root_tool["box"]`) {
		t.Fatalf("drift exited %d:\n%s", code, out)
	}

	w.writeAs("main.circuit.hcl", pipxVars{h.port, h.keyFile, h.knownHosts, "absent", ""})
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := pipxVersion(t, h, "root", "cowsay"); got != "" {
		t.Fatalf("root's cowsay after absent = %q", got)
	}
	if got := pipxVersion(t, h, "py", "cowsay"); got == "" {
		t.Fatal("removing root's cowsay took py's too")
	}
	plan("after absent")
}

// A step run as another user ignores what the connecting session's
// environment says about where pipx and pip put things, keeps its index
// settings, and its latest check asks the index pipx installed the tool
// from.
func TestPipxCallerEnvironment(t *testing.T) {
	h := startHost(t, "ubuntu2404")
	h.exec("", "sh", "-c", "useradd -m py && apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q pipx")
	// Installed by hand with an index option pipx stores and upgrades with.
	h.exec("", "runuser", "-u", "py", "--", "sh", "-c", "cd && HOME=/home/py pipx install --index-url https://pypi.org/simple cowsay==6.0")
	// A mirror that has nothing, whose log shows whether pip asked it.
	h.exec("", "sh", "-c", "mkdir -p /srv/mirror/simple && cd /srv/mirror && nohup python3 -m http.server 8000 >/tmp/mirror.log 2>&1 </dev/null &")
	// Every session root logs in with now points pipx elsewhere, and pip
	// at the mirror too.
	h.exec("", "sh", "-c", `printf '%s\n' 'UsePAM no' 'SetEnv PIPX_HOME=/tmp/elsewhere PIPX_BIN_DIR=/tmp/elsewhere/bin PIP_CACHE_DIR=/tmp/elsewhere/cache XDG_DATA_HOME=/tmp/elsewhere PIP_EXTRA_INDEX_URL=http://127.0.0.1:8000/simple/' > /etc/ssh/sshd_config.d/00-conn3x-test.conf && systemctl restart ssh`)

	w := newWorkdir(t, "pipx_env")
	w.writeAs("main.circuit.hcl", pipxVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := pipxVersion(t, h, "py", "cowsay"); got == "" || got == "6.0" {
		t.Fatalf("py's cowsay after latest = %q", got)
	}
	if out := h.exec("", "sh", "-c", "ls -A /tmp/elsewhere 2>/dev/null; true"); out != "" {
		t.Fatalf("pipx used the caller's PIPX_HOME:\n%s", out)
	}
	if out := h.exec("", "cat", "/tmp/mirror.log"); !strings.Contains(out, "GET /simple/cowsay/") {
		t.Fatalf("pip didn't ask the caller's PIP_EXTRA_INDEX_URL:\n%s", out)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after latest is not empty:\n%s", out)
	}
}
