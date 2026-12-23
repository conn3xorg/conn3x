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

// A role's dirname, basename and lower filters on its defaults write the
// paths Python's os.path and str.lower give, with the role's values and
// with the caller's, and a caller's value lower can't match stops the plan.
func TestConvertRoleFilters(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	role := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role", "filters")
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_filters")
	if out, code := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-filters"); code != 0 || !strings.Contains(out, "Converted all 3 tasks.") {
		t.Fatalf("convert exited %d:\n%s", code, out)
	}
	type vars struct{ Port, Key, KnownHosts, Conf, Distro string }
	list := "find /opt/filters | sort"

	// dirname and basename aren't plain filters, so the rule withholds
	// filters_conf; the caller sets the role's own value (#2220 rescan 56).
	w.write(vars{Port: h.port, Key: h.keyFile, KnownHosts: h.knownHosts, Conf: "/opt/filters/a/app.conf"})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got, want := h.exec("", "sh", "-c", list), "/opt/filters\n/opt/filters/a\n/opt/filters/app.conf\n/opt/filters/ubuntu.list\n"; got != want {
		t.Fatalf("host after apply has %q; want %q", got, want)
	}

	// Python's dirname keeps a doubled / inside the path.
	w.write(vars{Port: h.port, Key: h.keyFile, KnownHosts: h.knownHosts, Conf: "/opt/filters/b//c/x.cnf", Distro: "DEBIAN"})
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got, want := h.exec("", "sh", "-c", list), "/opt/filters\n/opt/filters/a\n/opt/filters/app.conf\n/opt/filters/b\n/opt/filters/b/c\n/opt/filters/debian.list\n/opt/filters/ubuntu.list\n/opt/filters/x.cnf\n"; got != want {
		t.Fatalf("host after the caller's values has %q; want %q", got, want)
	}

	w.write(vars{Port: h.port, Key: h.keyFile, KnownHosts: h.knownHosts, Conf: "/opt/filters/a/app.conf", Distro: "İSTANBUL"})
	if out, code := w.conn3x("plan", "-no-color"); code == 0 || !strings.Contains(out, "must be ASCII") {
		t.Fatalf("plan with a non-ASCII distro exited %d:\n%s", code, out)
	}
}
