// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"slices"
	"testing"
)

func TestTextExpr(t *testing.T) {
	r := &role{defaults: map[string]*roleDefault{
		"area": {value: ""}, "name": {value: "web"}, "n": {value: "3", number: true},
		"b": {value: "true", boolean: true}, "item": {item: true},
	}, computed: map[string]string{"name": `"x"`}}
	for _, c := range []struct{ in, hcl, val string }{
		{" area ", "var.area", ""},
		{"'.' + area if area else ''", `var.area != "" ? ".${var.area}" : ""`, ""},
		{"name ~ '-' if not area else area", `var.area == "" ? "${local.name}-" : var.area`, "web-"},
		{`"a" + 'b'`, `"ab"`, "ab"},
	} {
		h, v, _, ok := r.textExpr(c.in, "k", "item")
		if !ok || h != c.hcl || v != c.val {
			t.Errorf("%q: got %q %q %v, want %q %q", c.in, h, v, ok, c.hcl, c.val)
		}
	}
	_, _, refs, _ := r.textExpr("name + area if name else area", "k", "item")
	if !slices.Equal(refs, []string{"name", "area"}) {
		t.Errorf("refs %q", refs)
	}
	for _, in := range []string{
		"area | lower", "(area)", "area.x", "area[0]", "n", "b", "item", "k", "'a' + n",
		"'a' if area", "'a' if area else 'b' if name else 'c'", "'a' if area == 'x' else 'b'",
		"'a' if b else 'c'", "'{{ x }}'", "'a,b'", `'a\'b'`, "area +", "+ area", "area area",
		"'a' if not not area else 'b'", "nope",
	} {
		if h, _, _, ok := r.textExpr(in, "k", "item"); ok {
			t.Errorf("%q: got %q, want a refusal", in, h)
		}
	}
}
