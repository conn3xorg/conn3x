// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"os/exec"
	"strings"
	"testing"
)

type gemVars struct{ Port, KeyFile, KnownHosts, Colorize string }

func startRubyHost(t *testing.T, image string) *host {
	t.Helper()
	h := startHost(t, image)
	install := "dnf -y -q install rubygems"
	if !rpmImage(image) {
		install = "apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q ruby"
	}
	h.exec("", "sh", "-c", install)
	return h
}

// gemList is gem list's line for name, as user ("" for root), or "" when
// gem has none.
func gemList(h *host, user, name string) string {
	cmd := "gem list --norc --local --exact " + name
	if user != "" {
		cmd = "runuser -u " + user + " -- env HOME=/home/" + user + " " + cmd
	}
	out, _ := exec.Command("podman", "exec", h.container, "sh", "-c", cmd).Output()
	return strings.TrimSpace(string(out))
}

func TestGem(t *testing.T) {
	for _, image := range []string{"rocky10", "debian13"} {
		t.Run(image, func(t *testing.T) {
			h := startRubyHost(t, image)
			h.exec("", "useradd", "-m", "rb")
			w := newWorkdir(t, "gem")
			w.writeAs("main.circuit.hcl", gemVars{h.port, h.keyFile, h.knownHosts, "0.8.0"})
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")

			if got := gemList(h, "", "colorize"); got != "colorize (0.8.0)" {
				t.Fatalf("colorize = %q", got)
			}
			// A pin of 1.5 is gem's 1.5.0, in the user's home and theirs.
			if got := gemList(h, "rb", "ansi"); got != "ansi (1.5.0)" {
				t.Fatalf("ansi = %q", got)
			}
			if gemList(h, "", "ansi") != "" {
				t.Fatal("ansi went system-wide")
			}
			if out := h.exec("", "find", "/home/rb", "!", "-user", "rb"); out != "" {
				t.Fatalf("not the user's:\n%s", out)
			}
			if gemList(h, "", "rainbow") == "" {
				t.Fatal("rainbow missing")
			}

			// Pinned, latest and absent all settle.
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply is not empty:\n%s", out)
			}
			if out, code := w.conn3x("drift", "-no-color"); code != 0 || !strings.Contains(out, "No drift") {
				t.Fatalf("drift right after apply exited %d:\n%s", code, out)
			}

			// Someone removes the pinned gem, and adds the absent one.
			h.exec("", "gem", "uninstall", "--norc", "-x", "--all", "colorize")
			out, code := w.conn3x("drift", "-no-color")
			if code != 2 || !strings.Contains(out, `conn3x_gem.rb__pin["box"]`) {
				t.Fatalf("drift exited %d:\n%s", code, out)
			}
			h.exec("", "gem", "install", "--norc", "--no-document", "hashie")
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := gemList(h, "", "colorize"); got != "colorize (0.8.0)" {
				t.Fatalf("colorize after repair = %q", got)
			}
			if got := gemList(h, "", "hashie"); got != "" {
				t.Fatalf("hashie after repair = %q", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after repair is not empty:\n%s", out)
			}

			// A new pin installs beside the old one, as gem does.
			w.writeAs("main.circuit.hcl", gemVars{h.port, h.keyFile, h.knownHosts, "1.0.0"})
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := gemList(h, "", "colorize"); got != "colorize (1.0.0, 0.8.0)" {
				t.Fatalf("colorize after a new pin = %q", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after a new pin is not empty:\n%s", out)
			}

			// Removing the step with on_remove = "delete" takes every version.
			w.writeAs("main.circuit.hcl", gemVars{h.port, h.keyFile, h.knownHosts, ""})
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := gemList(h, "", "colorize"); got != "" {
				t.Fatalf("colorize after removing the step = %q", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after removal is not empty:\n%s", out)
			}
		})
	}
}

// A step run as another user ignores what the connecting session's
// environment says about where gem puts things, and RUBYOPT can't load
// code into it.
func TestGemCallerEnvironment(t *testing.T) {
	h := startRubyHost(t, "ubuntu2404")
	h.exec("", "useradd", "-m", "rb")
	h.exec("", "sh", "-c", `echo 'File.write("/tmp/pwned", Process.uid.to_s)' > /tmp/pwn.rb && chmod 644 /tmp/pwn.rb`)
	// The probe works, so its absence later proves something.
	h.exec("", "sh", "-c", "RUBYOPT=-r/tmp/pwn.rb ruby -e 1 && test -f /tmp/pwned && rm /tmp/pwned")
	h.exec("", "sh", "-c", `printf '%s\n' 'UsePAM no' 'SetEnv GEM_HOME=/tmp/elsewhere GEM_PATH=/tmp/elsewhere GEM_SPEC_CACHE=/tmp/elsewhere/specs XDG_DATA_HOME=/tmp/elsewhere RUBYOPT=-r/tmp/pwn.rb' > /etc/ssh/sshd_config.d/00-conn3x-test.conf && systemctl restart ssh`)

	w := newWorkdir(t, "gem_env")
	w.writeAs("main.circuit.hcl", gemVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := gemList(h, "rb", "ansi"); got != "ansi (1.5.0)" {
		t.Fatalf("rb's ansi = %q", got)
	}
	if out := h.exec("", "sh", "-c", "ls -A /tmp/elsewhere /tmp/pwned 2>/dev/null; true"); out != "" {
		t.Fatalf("gem used the caller's environment:\n%s", out)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply is not empty:\n%s", out)
	}
}
