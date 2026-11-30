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

// A role's whens on the system, a text default in a probe's stdout and a
// list's length through bool read as they do in Ansible: the Linux step
// always runs; with no version file the probe fails and the install step
// runs; with the wanted version in it neither the stale nor the install
// step does; with another version both do. One file in the list is true
// through bool, and two are false.
func TestConvertRoleWhenTail(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	role := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role", "whentail")
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_whentail")
	if out, _ := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-whentail"); !strings.Contains(out, "Converted all 5 tasks.") {
		t.Fatalf("convert:\n%s", out)
	}
	type vars struct{ Port, Key, KnownHosts, Files string }
	check := "for p in linux stale install one; do test -f /etc/whentail-$p && echo $p; done; rm -f /etc/whentail-stale /etc/whentail-install /etc/whentail-one"
	for _, tc := range []struct {
		name, version, files, want string
	}{
		{"no version file", "", "", "linux\ninstall\n"},
		{"the wanted version", "go 1.2.3\n", `"a"`, "linux\none\n"},
		{"another version", "go 9.9.9\n", `"a", "b"`, "linux\nstale\ninstall\n"},
	} {
		if tc.version != "" {
			h.exec(tc.version, "sh", "-c", "cat > /etc/whentail-version")
		}
		w.write(vars{h.port, h.keyFile, h.knownHosts, tc.files})
		w.mustConn3x("init", "-no-color")
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		if got := h.exec("", "sh", "-c", check); got != tc.want {
			t.Fatalf("%s: host has %q, want %q", tc.name, got, tc.want)
		}
	}
}
