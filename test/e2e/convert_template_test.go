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
// a list of maps' items, nested loops over their lists, printed bools,
// indent, values a vars file sets per family, defaults built from
// processor_vcpus and lists and text built with Jinja, converted to
// templatefile syntax, write on the host the bytes ansible-core's template
// action writes for the same values, kept in testdata/role/jinja.ansible,
// for each case in jinja.cases.json. cpu and nginx.conf, geerlingguy.nginx's,
// print the host's processor_vcpus, so Ansible renders those on the host
// itself, from the facts it gathers there.
func TestConvertRoleTemplates(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	roles := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role")
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_template")
	if out, _ := w.conn3x("convert", "ansible", "-role", filepath.Join(roles, "jinja"), "-out", "circuit-jinja"); !strings.Contains(out, "Converted all 24 tasks.") {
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
	// ansible-core 2.22 runs on Python 3.13 or later.
	h.exec("", "dnf", "-y", "-q", "install", "python3.14", "python3.14-pip")
	h.exec("", "python3.14", "-m", "venv", "/opt/ansible")
	h.exec("", "mkdir", "/root/r")
	for _, p := range []string{"jinja", "jinja.cases.json", "jinja.gen.py", "ansible-requirements.txt"} {
		run(t, "podman", "cp", filepath.Join(roles, p), h.container+":/root/r/"+p)
	}
	// Every package, ansible-core's dependencies too, is pinned by hash.
	h.exec("", "/opt/ansible/bin/pip", "install", "-q", "--require-hashes", "-r", "/root/r/ansible-requirements.txt")
	h.exec("", "env", "LC_ALL=C.UTF-8", "/opt/ansible/bin/python", "-I", "/root/r/jinja.gen.py", "/root/r/jinja", "/root/r/out", "--host-facts")
	onHost := map[string]bool{"cpu": true, "nginx.conf": true}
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
		// jinja_secret is a secret default, so the circuit leaves it out
		// (#2177); a case that doesn't set it gets the role's own value,
		// which Ansible rendered with.
		if _, ok := cases[name]["jinja_secret"]; !ok {
			extra.WriteString("  jinja_secret = \"s3cret\"\n")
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
			if strings.HasSuffix(f.Name(), ".debian") || strings.HasSuffix(f.Name(), "-Debian") {
				continue // the host is Red Hat family
			}
			want, err := os.ReadFile(filepath.Join(roles, "jinja.ansible", name, f.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if onHost[f.Name()] {
				want = []byte(h.exec("", "cat", "/root/r/out/"+name+"/"+f.Name()))
			}
			if got := h.exec("", "cat", "/tmp/jinja/"+f.Name()); got != string(want) {
				t.Errorf("case %s: /tmp/jinja/%s is\n%q\nAnsible wrote\n%q", name, f.Name(), got, want)
			}
		}
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("case %s: plan after apply:\n%s", name, out)
		}
	}
	// A version Conn3x can't compare as LooseVersion does stops the plan.
	w.write(vars{h.port, h.keyFile, h.knownHosts, `  jinja_version = "3.12b"` + "\n" + `  jinja_secret = "s3cret"` + "\n"})
	if out, _ := w.conn3x("plan", "-no-color"); !strings.Contains(out, "jinja_version must be numbers") {
		t.Fatalf("plan with jinja_version 3.12b:\n%s", out)
	}
}
