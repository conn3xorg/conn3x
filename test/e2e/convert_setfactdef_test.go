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

// geerlingguy.munin's set_fact, the caller's list if it set one, else the
// family's: the converter keeps its loop for review, as the caller's list
// is a value the role doesn't hold.
func TestConvertRoleSetFactDefault(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	roles := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role")
	// The caller's list is a name the role never sets, so the rule can't
	// check its value and keeps the loop for review (#2220 rescan 56); the
	// unit test TestSetFactDefaultMatchesAnsible still checks the
	// translation against Ansible with the rule off.
	w := newWorkdir(t, "convert_setfactdef")
	if out, _ := w.conn3x("convert", "ansible", "-role", filepath.Join(roles, "setfactdef"), "-out", "circuit-setfactdef"); !strings.Contains(out, "Converted 3 tasks.") || !strings.Contains(out, `loops over "setfactdef_wanted"`) {
		t.Fatalf("convert:\n%s", out)
	}
}
