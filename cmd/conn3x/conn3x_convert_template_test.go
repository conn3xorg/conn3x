// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"

	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// A Jinja template's text is text in the template convert writes, also
// where a comment sits between a $ or % and a {: templatefile renders the
// bytes Ansible and Salt do, and evaluates none of them.
func TestConvertTemplateTextStaysText(t *testing.T) {
	const j2 = "a ${# c #}{1 + 1} b\nc %{# c #}{ for x in [1, 2] }X%{# c #}{ endfor } d\n$${# c #}{file(\"/etc/hostname\")}\n"
	const rendered = "a ${1 + 1} b\nc %{ for x in [1, 2] }X%{ endfor } d\n$${file(\"/etc/hostname\")}\n"
	const tftpl = "a ${\"$\"}{1 + 1} b\nc ${\"%\"}{ for x in [1, 2] }X${\"%\"}{ endfor } d\n${\"$$\"}{file(\"/etc/hostname\")}\n"
	for name, tc := range map[string]struct {
		files map[string]string
		run   func(dir string, stdout, errOut *bytes.Buffer) int
		tftpl string
	}{
		"ansible": {
			map[string]string{
				"site.yml":                 "- hosts: all\n  roles: [web]\n",
				"roles/web/tasks/main.yml": "- name: Render\n  ansible.builtin.template:\n    src: t.j2\n    dest: /etc/t.conf\n    mode: \"0644\"\n",
				"roles/web/templates/t.j2": j2,
			},
			func(dir string, stdout, errOut *bytes.Buffer) int {
				return runConvert(filepath.Join(dir, "site.yml"), "", filepath.Join(dir, "out", "main.tf"), false, stdout, errOut)
			},
			"out/circuit-web/templates/t.tftpl",
		},
		"salt": {
			map[string]string{
				"a.sls": "x:\n  file.managed:\n    - name: /etc/x\n    - source: salt://t.j2\n    - template: jinja\n    - mode: '0644'\n",
				"t.j2":  j2,
			},
			func(dir string, stdout, errOut *bytes.Buffer) int {
				return runConvertSalt(dir, "a", "", "", filepath.Join(dir, "out", "a.tf"), stdout, errOut)
			},
			"out/templates/t.tftpl",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for p, s := range tc.files {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(filepath.Join(dir, "out"), 0o755); err != nil {
				t.Fatal(err)
			}
			var stdout, errOut bytes.Buffer
			if code := tc.run(dir, &stdout, &errOut); code != 0 {
				t.Fatalf("exited %d: %s", code, errOut.String())
			}
			b, err := os.ReadFile(filepath.Join(dir, tc.tftpl))
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != tftpl {
				t.Errorf("wrote %q, want %q", b, tftpl)
			}
			got, err := funcs.MakeTemplateFileFunc(dir, func() map[string]function.Function { return nil }, nil).Call([]cty.Value{cty.StringVal(tc.tftpl), cty.EmptyObjectVal})
			if err != nil {
				t.Fatal(err)
			}
			if got.AsString() != rendered {
				t.Errorf("templatefile renders %q, want %q", got.AsString(), rendered)
			}
		})
	}
}

// A literal $ before {{ var }} is text: the step writes $ and the value,
// as Ansible does, not the expression's source (#2078).
func TestConvertDollarBeforeVar(t *testing.T) {
	dir := t.TempDir()
	for p, s := range map[string]string{
		"site.yml":                    "- hosts: all\n  roles: [web]\n",
		"roles/web/defaults/main.yml": "price: \"5\"\n",
		"roles/web/tasks/main.yml":    "- ansible.builtin.lineinfile:\n    path: /tmp/x\n    create: true\n    line: \"cost ${{ price }}\"\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, errOut bytes.Buffer
	if code := runConvert(filepath.Join(dir, "site.yml"), "", filepath.Join(dir, "out", "main.tf"), false, &stdout, &errOut); code != 0 {
		t.Fatalf("exited %d: %s", code, errOut.String())
	}
	b, err := os.ReadFile(filepath.Join(dir, "out", "circuit-web", "main.circuit.hcl"))
	if err != nil {
		t.Fatal(err)
	}
	const want = `"cost ${"$"}${var.price}"`
	if !bytes.Contains(b, []byte("= "+want)) {
		t.Fatalf("missing %s in\n%s", want, b)
	}
	e, diags := hclsyntax.ParseExpression([]byte(want), "x.hcl", hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	v, diags := e.Value(&hcl.EvalContext{Variables: map[string]cty.Value{"var": cty.ObjectVal(map[string]cty.Value{"price": cty.StringVal("5")})}})
	if diags.HasErrors() || v.AsString() != "cost $5" {
		t.Errorf("renders %#v (%s), Ansible writes \"cost $5\"", v, diags)
	}
}
