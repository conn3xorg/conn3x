// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// TestVersionMatchesAnsible checks versionWhen's HCL, and compareVersions,
// which a vars file's value is tested with, against what ansible-core's
// version test gives in testdata/version.ansible.json (see
// version.gen.py) for every operator spelling: equal where both versions
// are numbers and dots, and otherwise refused, by the variable's
// validation or at convert time.
func TestVersionMatchesAnsible(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "version.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Ops   []string
		Cases [][3]string
	}
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	fns := map[string]function.Function{"concat": stdlib.ConcatFunc, "length": funcs.LengthFunc, "split": stdlib.SplitFunc, "tonumber": funcs.MakeToFunc(cty.Number)}
	r := &role{defaults: map[string]*roleDefault{"v": {value: "1"}}, computed: map[string]string{}}
	exact := 0
	for _, c := range golden.Cases {
		a, lit, want := c[0], c[1], c[2]
		for i, op := range golden.Ops {
			for _, form := range []string{"v is version('%s', '%s')", "v is version_compare('%s', operator='%s')", "v is not version(\"%s\", \"%s\", strict=False)"} {
				e := r.versionWhen(&yaml.Node{Value: fmt.Sprintf(form, lit, op)})
				if !looseDotted.MatchString(lit) {
					if e != "" {
						t.Fatalf("%q is version(%q, %q): converted, though %q isn't numbers and dots", a, lit, op, lit)
					}
					continue
				}
				if e == "" {
					t.Fatalf("%q is version(%q, %q): not converted", a, lit, op)
				}
				if !looseDotted.MatchString(a) {
					continue // the variable's validation refuses it
				}
				expr, diags := hclsyntax.ParseExpression([]byte(e), "when", hcl.InitialPos)
				if diags.HasErrors() {
					t.Fatal(diags)
				}
				got, diags := expr.Value(&hcl.EvalContext{Variables: map[string]cty.Value{"var": cty.ObjectVal(map[string]cty.Value{"v": cty.StringVal(a)})}, Functions: fns})
				if diags.HasErrors() {
					t.Fatalf("%s: %s", e, diags)
				}
				holds := want[i] == 'T'
				if form[5:9] == "not " {
					holds = !holds
				}
				if want[i] == 'E' || got.True() != holds {
					t.Fatalf("%q is version(%q, %q) in %q: Ansible %c, converter %v", a, lit, op, form, want[i], got.True())
				}
				// What a vars file's value is worked out with.
				cv := compareVersions(a, lit)
				if (map[string]bool{"==": cv == 0, "!=": cv != 0, "<": cv < 0, "<=": cv <= 0, ">": cv > 0, ">=": cv >= 0}[versionOps[op]]) != (want[i] == 'T') {
					t.Fatalf("compareVersions(%q, %q) = %d, against Ansible's %c for %s", a, lit, cv, want[i], op)
				}
				exact++
			}
		}
	}
	if exact != 3*14*480 {
		t.Fatalf("only %d exact checks", exact)
	}
}

// TestVersionArgs covers the arguments versionArgs refuses: Ansible's
// other version types, a strict compare, an unknown operator, a version
// that isn't a literal, and arguments Ansible itself refuses.
func TestVersionArgs(t *testing.T) {
	for args, ok := range map[string]bool{
		`'1.2'`:                                     true,
		`'1.2', '>='`:                               true,
		`'1.2', operator='<'`:                       true,
		`'1.2', '<', strict=False`:                  true,
		`'1.2', version_type='loose'`:               true,
		`version='1.2', operator='ne'`:              true,
		`'1.2', '<', strict=True`:                   false,
		`'1.2', version_type='strict'`:              false,
		`'1.2', version_type='semver'`:              false,
		`'1.2', version_type='semantic'`:            false,
		`'1.2', version_type='pep440'`:              false,
		`'1.2', strict=False, version_type='loose'`: false,
		`'1.2', '=>'`:                               false,
		`'1.2', '<', '>'`:                           false,
		`operator='<', '1.2'`:                       false,
		`'1.2', operator='<', operator='>'`:         false,
		`other_version`:                             false,
		`'1.2b'`:                                    false,
		`''`:                                        false,
	} {
		if _, _, got := versionArgs(args); got != ok {
			t.Errorf("versionArgs(%s) = %v, want %v", args, got, ok)
		}
	}
}

// A task's when on a version test of a text default converts, and the
// variable gets the validation that keeps the compare exact. A default
// in another form, or a version type other than loose, stays for review.
func TestRoleVersionWhen(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "php_version: '8.3'\nother_version: '8.3b'\n",
		"tasks/main.yml": `- name: New
  file: { path: /etc/php8, state: directory }
  when: php_version is version('8.0', '>=')
- name: Not old
  file: { path: /etc/php7, state: absent }
  when:
    - php_version is not version_compare('7.4', operator='le')
- name: Text
  file: { path: /etc/x, state: directory }
  when: other_version is version('8.0', '>=')
- name: Strict
  file: { path: /etc/y, state: directory }
  when: php_version is version('8.0', '>=', strict=True)
`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if res.Converted != 2 || len(res.Review) != 2 {
		t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
	}
	main, vars := string(res.Files["main.circuit.hcl"]), string(res.Files["variables.tf"])
	for _, want := range []string{
		`when = concat([for d in concat([for i, c in split(".", var.php_version) : tonumber(c) - [8, 0][i] if i < 2], [length(split(".", var.php_version)) - 2]) : d if d != 0], [0])[0] >= 0`,
		`when = !(concat([for d in concat([for i, c in split(".", var.php_version) : tonumber(c) - [7, 4][i] if i < 2], [length(split(".", var.php_version)) - 2]) : d if d != 0], [0])[0] <= 0)`,
	} {
		if !strings.Contains(main, want) {
			t.Errorf("no %s in\n%s", want, main)
		}
	}
	if !strings.Contains(vars, `condition     = can(regex("^[0-9]{1,100}(?:\\.[0-9]{1,100})*$", var.php_version))`) || strings.Count(vars, "can(regex(") != 1 {
		t.Errorf("validation:\n%s", vars)
	}
}
