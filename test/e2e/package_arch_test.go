// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"runtime"
	"strings"
	"testing"
)

// package on Arch Linux installs with pacman, plans clean, refuses a
// version, and removes the package.
func TestPackageArch(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the archlinux image is x86_64 only")
	}
	h := startHost(t, "archlinux")
	installed := func() string { return h.exec("", "sh", "-c", "pacman -Q tree 2>/dev/null; true") }
	w := newWorkdir(t, "package_arch")
	vars := alpineVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts, State: "present"}
	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	got := installed()
	if !strings.HasPrefix(got, "tree ") {
		t.Fatalf("after apply: %q", got)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}

	vars.State = "latest"
	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan with state latest:\n%s", out)
	}

	vars.State, vars.Version = "present", strings.Fields(got)[1]
	w.writeAs("main.circuit.hcl", vars)
	// The refusal comes at apply, before pacman runs, for a value new to
	// the step; the wrapped diagnostic is read with its spaces joined.
	if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code == 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), "version doesn't apply on Arch Linux") {
		t.Fatalf("apply with version, exit %d:\n%s", code, out)
	}
	if got := installed(); !strings.HasPrefix(got, "tree ") {
		t.Fatalf("after the refused apply: %q", got)
	}

	vars.State, vars.Version = "absent", ""
	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := strings.TrimSpace(installed()); got != "" {
		t.Fatalf("after state absent: %q", got)
	}
}
