// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A template task whose src is a role default, as geerlingguy.security's
// jail.local, writes on the host the bytes ansible-core writes, kept in
// testdata/role/swap.ansible: with the role's own template, and with a
// caller's in its place, a .tftpl for Conn3x where Ansible took a .j2 from
// the playbook's templates/. A caller who sets the Jinja template, as the
// role's README says to, is stopped by the variable's validation.
func TestConvertRoleTemplateSrcDefault(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	roles := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role")
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_template_src")
	if out, _ := w.conn3x("convert", "ansible", "-role", filepath.Join(roles, "swap"), "-out", "circuit-swap"); !strings.Contains(out, "Converted all 2 tasks.") {
		t.Fatalf("convert:\n%s", out)
	}
	mine, err := os.ReadFile(filepath.Join(roles, "swap.caller", "my-jail.local.tftpl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(w.dir, "templates"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.dir, "templates", "my-jail.local.tftpl"), mine, 0o644); err != nil {
		t.Fatal(err)
	}
	type vars struct{ Port, Key, KnownHosts, Extra string }
	const set = "  security_fail2ban_custom_configuration_template = "

	w.write(vars{h.port, h.keyFile, h.knownHosts, set + `"my-jail.local.j2"` + "\n"})
	w.mustConn3x("init", "-no-color")
	if out, code := w.conn3x("plan", "-no-color"); code == 0 || !strings.Contains(out, "Conn3x renders templatefile syntax") {
		t.Fatalf("plan with a Jinja template exited %d:\n%s", code, out)
	}

	for _, c := range []struct{ name, extra string }{
		{"default", ""},
		{"override", set + `"${path.module}/templates/my-jail.local.tftpl"` + "\n"},
	} {
		w.write(vars{h.port, h.keyFile, h.knownHosts, c.extra})
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		want, err := os.ReadFile(filepath.Join(roles, "swap.ansible", c.name, "jail.local"))
		if err != nil {
			t.Fatal(err)
		}
		if got := h.exec("", "cat", "/tmp/swap/jail.local"); got != string(want) {
			t.Errorf("case %s: /tmp/swap/jail.local is\n%q\nAnsible wrote\n%q", c.name, got, want)
		}
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("case %s: plan after apply:\n%s", c.name, out)
		}
	}
}
