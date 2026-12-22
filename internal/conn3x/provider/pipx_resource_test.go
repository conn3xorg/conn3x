// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/modules/pipx"
	"github.com/opentofu/opentofu/internal/plans/objchange"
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

// Refresh reads no newest version for a step that isn't latest, so turning
// away from latest must not plan the old one as kept.
func TestPipxLatestToPresent(t *testing.T) {
	prior := pipxObj(map[string]cty.Value{"state": cty.StringVal("latest"), "installed_version": cty.StringVal("6.1"), "latest_version": cty.StringVal("6.1"), "id": cty.StringVal("x"), "on_remove": cty.StringVal("forget")})
	for _, pin := range []cty.Value{cty.NullVal(cty.String), cty.StringVal("6.1")} {
		config := pipxObj(map[string]cty.Value{"state": cty.StringVal("present"), "version": pin, "id": cty.StringVal("x"), "on_remove": cty.StringVal("forget")})
		planned := planPipx(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: config}).PlannedState
		final := pipxState(planned, pipx.Actual{Installed: true, Version: "6.1"})
		for _, err := range objchange.AssertObjectCompatible(pipxSchema().Block, planned, final) {
			t.Errorf("pin %#v: apply result doesn't fit the plan: %v", pin, err)
		}
		again := planPipx(providers.PlanResourceChangeRequest{PriorState: final, ProposedNewState: config}).PlannedState
		if !again.RawEquals(final) {
			t.Errorf("pin %#v: plan after apply should be settled:\n%#v\n%#v", pin, again, final)
		}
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
