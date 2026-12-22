// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/providers"
)

func pipxObj(attrs map[string]cty.Value) cty.Value {
	ty := pipxSchema().Block.ImpliedType()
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
	vals["name"] = cty.StringVal("black")
	for k, v := range attrs {
		vals[k] = v
	}
	return cty.ObjectVal(vals)
}

func TestPipxPlanReadsWhatRefreshRecorded(t *testing.T) {
	base := map[string]cty.Value{"version": cty.StringVal("24.10"), "state": cty.StringVal("present"), "id": cty.StringVal("x"), "on_remove": cty.StringVal("forget")}
	with := func(extra map[string]cty.Value) cty.Value {
		m := map[string]cty.Value{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return pipxObj(m)
	}
	plan := func(p, n cty.Value) providers.PlanResourceChangeResponse {
		return planPipx(providers.PlanResourceChangeRequest{PriorState: p, ProposedNewState: n})
	}
	prior := with(map[string]cty.Value{"installed_version": cty.StringVal("24.10.0")})
	if got := plan(prior, prior).PlannedState.GetAttr("installed_version"); !got.RawEquals(cty.StringVal("24.10.0")) {
		t.Fatalf("settled plan: %#v", got)
	}
	drifted := with(map[string]cty.Value{"installed_version": cty.StringVal("24.8.0")})
	if got := plan(drifted, prior).PlannedState.GetAttr("installed_version"); got.IsKnown() {
		t.Fatalf("drifted plan: %#v", got)
	}
	latest := with(map[string]cty.Value{"state": cty.StringVal("latest"), "version": cty.NullVal(cty.String), "installed_version": cty.StringVal("24.10.0"), "latest_version": cty.StringVal("25.1.0")})
	if got := plan(latest, latest).PlannedState.GetAttr("installed_version"); got.IsKnown() {
		t.Fatalf("a newer release should plan an upgrade: %#v", got)
	}
	toLatest := with(map[string]cty.Value{"state": cty.StringVal("latest"), "version": cty.NullVal(cty.String)})
	if got := plan(prior, toLatest).PlannedState.GetAttr("installed_version"); got.IsKnown() {
		t.Fatalf("turning to latest before the newest is read should plan a change: %#v", got)
	}
	moved := plan(prior, with(map[string]cty.Value{"user": cty.StringVal("app")}))
	if len(moved.RequiresReplace) != 1 {
		t.Fatalf("moving the tool to another user should replace: %v", moved.RequiresReplace)
	}
	if got := plan(prior, with(map[string]cty.Value{"version": cty.StringVal("25.1")})).RequiresReplace; len(got) != 0 {
		t.Fatalf("a new pin should update in place: %v", got)
	}
}

func TestPipxValidate(t *testing.T) {
	for _, bad := range []map[string]cty.Value{
		{"name": cty.StringVal("black --index-url http://x")},
		{"name": cty.StringVal("black[d]")},
		{"version": cty.StringVal(">=24")},
		{"version": cty.StringVal("24.1"), "state": cty.StringVal("latest")},
		{"user": cty.StringVal("no such user")},
		{"state": cty.StringVal("installed")},
		{"on_remove": cty.StringVal("explode")},
	} {
		if !validatePipx(pipxObj(bad)).HasErrors() {
			t.Errorf("accepted %v", bad)
		}
	}
	for _, good := range []map[string]cty.Value{nil, {"user": cty.StringVal("app"), "version": cty.StringVal("24.10.0")}, {"state": cty.StringVal("absent")}} {
		if d := validatePipx(pipxObj(good)); d.HasErrors() {
			t.Error(d.Err())
		}
	}
}
