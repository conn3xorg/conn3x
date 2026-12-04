// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/providers"
)

func gemObj(attrs map[string]cty.Value) cty.Value {
	ty := gemSchema().Block.ImpliedType()
	vals := map[string]cty.Value{}
	for name, at := range ty.AttributeTypes() {
		vals[name] = cty.NullVal(at)
	}
	sshVals := map[string]cty.Value{}
	for name, at := range ty.AttributeType("ssh").AttributeTypes() {
		sshVals[name] = cty.NullVal(at)
	}
	sshVals["host"] = cty.StringVal("203.0.113.10")
	vals["ssh"] = cty.ObjectVal(sshVals)
	vals["name"] = cty.StringVal("rake")
	for k, v := range attrs {
		vals[k] = v
	}
	return cty.ObjectVal(vals)
}

func TestGemPlanReadsWhatRefreshRecorded(t *testing.T) {
	base := map[string]cty.Value{"version": cty.StringVal("13.2"), "state": cty.StringVal("present"), "id": cty.StringVal("x"), "on_remove": cty.StringVal("forget")}
	with := func(extra map[string]cty.Value) cty.Value {
		m := map[string]cty.Value{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return gemObj(m)
	}
	plan := func(p, n cty.Value) providers.PlanResourceChangeResponse {
		return planGem(providers.PlanResourceChangeRequest{PriorState: p, ProposedNewState: n})
	}
	prior := with(map[string]cty.Value{"installed_version": cty.StringVal("13.2.0")})
	if got := plan(prior, prior).PlannedState.GetAttr("installed_version"); !got.RawEquals(cty.StringVal("13.2.0")) {
		t.Fatalf("settled plan: %#v", got)
	}
	drifted := with(map[string]cty.Value{"installed_version": cty.StringVal("13.1.0")})
	if got := plan(drifted, prior).PlannedState.GetAttr("installed_version"); got.IsKnown() {
		t.Fatalf("drifted plan: %#v", got)
	}
	moved := plan(prior, with(map[string]cty.Value{"user_install": cty.True}))
	if len(moved.RequiresReplace) != 1 {
		t.Fatalf("moving the gem to a user's home should replace: %v", moved.RequiresReplace)
	}
}

func TestGemValidate(t *testing.T) {
	for _, bad := range []map[string]cty.Value{
		{"name": cty.StringVal("rake --source http://x")},
		{"version": cty.StringVal("~> 13")},
		{"user": cty.StringVal("app")}, // without user_install
		{"user": cty.StringVal("no such user"), "user_install": cty.True},
		{"state": cty.StringVal("installed")},
		{"on_remove": cty.StringVal("explode")},
	} {
		if !validateGem(gemObj(bad)).HasErrors() {
			t.Errorf("accepted %v", bad)
		}
	}
	for _, good := range []map[string]cty.Value{nil, {"user": cty.StringVal("app"), "user_install": cty.True}} {
		if d := validateGem(gemObj(good)); d.HasErrors() {
			t.Error(d.Err())
		}
	}
}
