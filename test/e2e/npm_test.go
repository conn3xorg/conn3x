// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

type npmVars struct{ Port, KeyFile, KnownHosts, Semver, LeftPad string }

func startNodeHost(t *testing.T, image string) *host {
	t.Helper()
	h := startHost(t, image)
	install := "dnf -y -q install nodejs npm"
	if !rpmImage(image) {
		install = "apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q nodejs npm"
	}
	h.exec("", "sh", "-c", install)
	return h
}

// npmVersion is what npm ls reports at the top of the tree, global or in dir.
func npmVersion(h *host, dir, name string) string {
	args := []string{"exec", h.container, "sh", "-c"}
	if dir == "" {
		args = append(args, "npm ls -g --json --depth=0 "+name+" || true")
	} else {
		args = append(args, "cd "+dir+" && npm ls --json --depth=0 "+name+" || true")
	}
	out, _ := exec.Command("podman", args...).Output()
	var tree struct {
		Dependencies map[string]struct{ Version string }
	}
	_ = json.Unmarshal(out, &tree)
	return tree.Dependencies[name].Version
}

func TestNpm(t *testing.T) {
	for _, image := range []string{"rocky10", "debian13"} {
		t.Run(image, func(t *testing.T) {
			h := startNodeHost(t, image)
			h.exec("", "mkdir", "-p", "/opt/app")
			w := newWorkdir(t, "npm")
			w.writeAs("main.circuit.hcl", npmVars{h.port, h.keyFile, h.knownHosts, "7.6.3", "1.3.0"})
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")

			if got := npmVersion(h, "", "semver"); got != "7.6.3" {
				t.Fatalf("semver = %q", got)
			}
			if got := npmVersion(h, "/opt/app", "left-pad"); got != "1.3.0" {
				t.Fatalf("left-pad = %q", got)
			}
			if got := npmVersion(h, "/opt/app", "is-number"); got == "" {
				t.Fatal("is-number missing")
			}

			// Pinned and latest both settle.
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply is not empty:\n%s", out)
			}

			// Someone moves a pin by hand.
			h.exec("", "sh", "-c", "cd /opt/app && npm install --no-fund --no-audit --loglevel=error left-pad@1.2.0")
			out, code := w.conn3x("drift", "-no-color")
			if code != 2 || !strings.Contains(out, `conn3x_npm.node__dep["box"]`) {
				t.Fatalf("drift exited %d:\n%s", code, out)
			}
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := npmVersion(h, "/opt/app", "left-pad"); got != "1.3.0" {
				t.Fatalf("left-pad after repair = %q", got)
			}

			// Changing the pins goes up globally and down in the project.
			w.writeAs("main.circuit.hcl", npmVars{h.port, h.keyFile, h.knownHosts, "7.7.1", "1.2.0"})
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := npmVersion(h, "", "semver"); got != "7.7.1" {
				t.Fatalf("semver after a higher pin = %q", got)
			}
			if got := npmVersion(h, "/opt/app", "left-pad"); got != "1.2.0" {
				t.Fatalf("left-pad after a lower pin = %q", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after changing pins is not empty:\n%s", out)
			}

			// state = "absent" takes both out, and settles.
			w.writeAs("main.circuit.hcl", npmVars{h.port, h.keyFile, h.knownHosts, "", ""})
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := npmVersion(h, "", "semver"); got != "" {
				t.Fatalf("semver after removal = %q", got)
			}
			if got := npmVersion(h, "/opt/app", "left-pad"); got != "" {
				t.Fatalf("left-pad after removal = %q", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after removal is not empty:\n%s", out)
			}
		})
	}
}

// A step run as another user ignores what the connecting session's
// environment says about where npm puts things, NODE_OPTIONS can't load
// code into it, and the caller's registry is still the one asked.
func TestNpmCallerEnvironment(t *testing.T) {
	h := startNodeHost(t, "ubuntu2404")
	h.exec("", "sh", "-c", "apt-get install -y -q python3 >/dev/null")
	h.exec("", "sh", "-c", `useradd -m js && runuser -u js -- sh -c 'echo prefix=/home/js/.npm-global > /home/js/.npmrc'`)
	h.exec("", "sh", "-c", `echo 'require("fs").writeFileSync("/tmp/pwned", String(process.getuid()))' > /tmp/pwn.js && chmod 644 /tmp/pwn.js`)
	// The probe works, so its absence later proves something.
	h.exec("", "sh", "-c", "NODE_OPTIONS=--require=/tmp/pwn.js node -e 1 && test -f /tmp/pwned && rm /tmp/pwned")
	// A registry with one package, whose log shows whether npm asked it.
	h.exec("", "sh", "-c", `set -e
mkdir -p /srv/pkg/package /srv/reg && cd /srv/pkg
echo '{"name":"conn3x-e2e-probe","version":"1.0.0"}' > package/package.json
tar -czf /srv/reg/conn3x-e2e-probe-1.0.0.tgz package
echo '{"name":"conn3x-e2e-probe","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"conn3x-e2e-probe","version":"1.0.0","dist":{"tarball":"http://127.0.0.1:8000/conn3x-e2e-probe-1.0.0.tgz"}}}}' > /srv/reg/conn3x-e2e-probe
cd /srv/reg && nohup python3 -m http.server 8000 >/tmp/registry.log 2>&1 </dev/null &`)
	h.exec("", "sh", "-c", `printf '%s\n' 'UsePAM no' 'SetEnv NODE_OPTIONS=--require=/tmp/pwn.js NPM_CONFIG_PREFIX=/tmp/elsewhere npm_config_cache=/tmp/elsewhere/cache PREFIX=/tmp/elsewhere npm_config_registry=http://127.0.0.1:8000/' > /etc/ssh/sshd_config.d/00-conn3x-test.conf && systemctl restart ssh`)

	w := newWorkdir(t, "npm_env")
	w.writeAs("main.circuit.hcl", npmVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if out := h.exec("", "sh", "-c", "stat -c %U /home/js/.npm-global/lib/node_modules/conn3x-e2e-probe/package.json"); strings.TrimSpace(out) != "js" {
		t.Fatalf("not in js's prefix: %q", out)
	}
	if out := h.exec("", "sh", "-c", "ls -A /tmp/elsewhere /tmp/pwned 2>/dev/null; true"); out != "" {
		t.Fatalf("npm used the caller's environment:\n%s", out)
	}
	if out := h.exec("", "cat", "/tmp/registry.log"); !strings.Contains(out, "GET /conn3x-e2e-probe ") {
		t.Fatalf("npm didn't ask the caller's npm_config_registry:\n%s", out)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply is not empty:\n%s", out)
	}
}
