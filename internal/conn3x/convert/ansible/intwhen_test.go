// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/tryfunc"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// A text default read through Jinja's int filter, whole or its part
// before a separator, as solr tests its major version.
func TestIntWhen(t *testing.T) {
	r := &role{defaults: map[string]*roleDefault{"v": {value: "9.11.0"}, "n": {value: "5", number: true}, "b": {value: "true", boolean: true}}, computed: map[string]string{}}
	n := `tonumber(trimspace(split(".", var.v)[0]))`
	split := "try(" + n + " < 0 ? ceil(" + n + ") : floor(" + n + "), 0)"
	n = `tonumber(trimspace(var.v))`
	whole := "try(" + n + " < 0 ? ceil(" + n + ") : floor(" + n + "), 0)"
	for cond, want := range map[string]string{
		"v.split('.')[0]|int >= 5":    split + " >= 5",
		`v.split(".")[0] | int < -1`:  split + " < -1",
		"(v | int) == 9":              whole + " == 9",
		"v|int != 0":                  whole + " != 0",
		"v.split('.')[1]|int >= 5":    "", // [1] can be missing, and Ansible would stop
		"v.split('')[0]|int >= 5":     "", // Python refuses an empty separator
		"(v | int >= 5":               "",
		"v | int >= 5.5":              "",
		"n | int >= 5":                "", // a number default isn't text
		"b | int >= 1":                "",
		"missing | int >= 1":          "",
		"v.split('.')[0]|int >= v":    "",
		"v | int(base=16) >= 1":       "",
		"v.split('.')[0] | float > 1": "",
	} {
		if got := r.intWhen(&yaml.Node{Kind: yaml.ScalarNode, Value: cond}); got != want {
			t.Errorf("%s:\n got %s\nwant %s", cond, got, want)
		}
	}
}

// The HCL intWhen writes gives what Jinja's do_int gives, in Python:
// int(s), else int(float(s)), else 0. Whole is v | int, dash is
// v.split('-')[0] | int, whose part can keep a fraction.
func TestIntWhenMatchesJinja(t *testing.T) {
	fns := map[string]function.Function{"ceil": stdlib.CeilFunc, "floor": stdlib.FloorFunc, "split": stdlib.SplitFunc, "trimspace": stdlib.TrimSpaceFunc, "try": tryfunc.TryFunc, "tonumber": funcs.MakeToFunc(cty.Number)}
	r := &role{defaults: map[string]*roleDefault{"v": {value: "1"}}, computed: map[string]string{}}
	for _, c := range []struct {
		v           string
		whole, dash int
	}{
		{"9.11.0", 0, 0}, {"4.9", 4, 4}, {"-4.5", -4, 0}, {"08", 8, 8}, {"1e1", 10, 10}, {"abc", 0, 0},
		{"", 0, 0}, {" 7 ", 7, 7}, {"-0.5", 0, 0}, {"4.9-rc", 0, 4}, {"10", 10, 10},
	} {
		for form, want := range map[string]int{"v | int == %d": c.whole, "v.split('-')[0] | int == %d": c.dash} {
			e := r.intWhen(&yaml.Node{Value: fmt.Sprintf(form, want)})
			expr, diags := hclsyntax.ParseExpression([]byte(e), "when", hcl.InitialPos)
			if diags.HasErrors() {
				t.Fatalf("%s: %s", e, diags)
			}
			got, diags := expr.Value(&hcl.EvalContext{Variables: map[string]cty.Value{"var": cty.ObjectVal(map[string]cty.Value{"v": cty.StringVal(c.v)})}, Functions: fns})
			if diags.HasErrors() || !got.True() {
				t.Errorf("%q in %q: Jinja gives %d, the HCL doesn't (%s)", c.v, form, want, diags)
			}
		}
	}
}
