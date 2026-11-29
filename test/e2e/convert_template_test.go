// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2/hclwrite"
	ctyjson "github.com/zclconf/go-cty/cty/json"
)

// Templates with Jinja's if, elif, else, for, block, comments, the fields of
// a list of maps' items, printed bools, indent and values a vars file sets
// per family, converted to
// templatefile syntax, write on the host the bytes ansible-core's template
// action writes for the same values, kept in testdata/role/jinja.ansible,
// for each case in jinja.cases.json.
func TestConvertRoleTemplates(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	roles := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role")
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_template")
	if out, _ := w.conn3x("convert", "ansible", "-role", filepath.Join(roles, "jinja"), "-out", "circuit-jinja"); !strings.Contains(out, "Converted all 16 tasks.") {
		t.Fatalf("convert:\n%s", out)
	}
	b, err := os.ReadFile(filepath.Join(roles, "jinja.cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases map[string]map[string]json.RawMessage
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	type vars struct{ Port, Key, KnownHosts, Extra string }
	initDone := false
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range cases {
			if !yield(k) {
				return
			}
		}
	}) {
		var extra strings.Builder
		for _, k := range slices.Sorted(func(yield func(string) bool) {
			for k := range cases[name] {
				if !yield(k) {
					return
				}
			}
		}) {
			typ, err := ctyjson.ImpliedType(cases[name][k])
			if err != nil {
				t.Fatal(err)
			}
			v, err := ctyjson.Unmarshal(cases[name][k], typ)
			if err != nil {
				t.Fatal(err)
			}
			extra.WriteString("  " + k + " = " + string(hclwrite.TokensForValue(v).Bytes()) + "\n")
		}
		w.write(vars{h.port, h.keyFile, h.knownHosts, extra.String()})
		if !initDone {
			w.mustConn3x("init", "-no-color")
			initDone = true
		}
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		files, err := os.ReadDir(filepath.Join(roles, "jinja.ansible", name))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f.Name(), ".debian") {
				continue // the host is Red Hat family
			}
			want, err := os.ReadFile(filepath.Join(roles, "jinja.ansible", name, f.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if got := h.exec("", "cat", "/tmp/jinja/"+f.Name()); got != string(want) {
				t.Errorf("case %s: /tmp/jinja/%s is\n%q\nAnsible wrote\n%q", name, f.Name(), got, want)
			}
		}
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("case %s: plan after apply:\n%s", name, out)
		}
	}
}
