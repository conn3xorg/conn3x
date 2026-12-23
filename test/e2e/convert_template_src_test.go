// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A template task whose src is a role default, as geerlingguy.security's
// jail.local: a template's src is free text, so convert withholds the
// default and the task stays for review (#2220). The rest of the role
// applies, and the next plan is empty.
func TestConvertRoleTemplateSrcDefault(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	roles := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role")
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_template_src")
	if out, _ := w.conn3x("convert", "ansible", "-role", filepath.Join(roles, "swap"), "-out", "circuit-swap"); !strings.Contains(out, "Converted 1 task. 1 thing needs you") || !strings.Contains(out, "renders a template named by a role default the converter withholds") {
		t.Fatalf("convert:\n%s", out)
	}
	type vars struct{ Port, Key, KnownHosts, Extra string }
	w.write(vars{h.port, h.keyFile, h.knownHosts, withheld(t, filepath.Join(roles, "swap"), filepath.Join(w.dir, "circuit-swap"), nil)})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := h.exec("", "sh", "-c", "test -d /tmp/swap && echo dir; test -e /tmp/swap/jail.local && echo jail; true"); got != "dir\n" {
		t.Errorf("host has %q, want the directory and no jail.local", got)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}
}
