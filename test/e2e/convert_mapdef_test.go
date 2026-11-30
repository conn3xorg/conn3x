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

// A role's whens on map defaults read as they do in ansible-core 2.22.0:
// a key compared with text, the keys of an empty map counted, and a list
// of maps' length. With the defaults, the flannel and entries steps run;
// a caller's maps replace the defaults whole, so with another network,
// an option and no entries only the other and options steps do.
func TestConvertRoleMapDefaults(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	role := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role", "mapdef")
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_mapdef")
	if out, _ := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-mapdef"); !strings.Contains(out, "Converted all 4 tasks.") {
		t.Fatalf("convert:\n%s", out)
	}
	type vars struct{ Port, Key, KnownHosts, Vars string }
	check := "for p in flannel other opts hba; do test -f /etc/mapdef-$p && echo $p; done; rm -f /etc/mapdef-*"
	for _, tc := range []struct {
		name, vars, want string
	}{
		{"the defaults", "", "flannel\nhba\n"},
		{"the caller's maps", "  mapdef_net  = { cni = \"calico\" }\n  mapdef_opts = { debug = \"true\" }\n  mapdef_hba  = []\n", "other\nopts\n"},
	} {
		w.write(vars{h.port, h.keyFile, h.knownHosts, tc.vars})
		w.mustConn3x("init", "-no-color")
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		if got := h.exec("", "sh", "-c", check); got != tc.want {
			t.Fatalf("%s: host has %q, want %q", tc.name, got, tc.want)
		}
	}
}
