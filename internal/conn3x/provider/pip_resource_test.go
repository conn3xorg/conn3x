// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/modules/pip"
	"github.com/opentofu/opentofu/internal/plans/objchange"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

func pipObj(attrs map[string]cty.Value) cty.Value {
	ty := pipSchema().Block.ImpliedType()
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
	vals["name"] = cty.StringVal("six")
	vals["venv"] = cty.StringVal("/opt/v")
	for k, v := range attrs {
		vals[k] = v
	}
	return cty.ObjectVal(vals)
}

func TestPipPlanReadsWhatRefreshRecorded(t *testing.T) {
	prior := pipObj(map[string]cty.Value{"version": cty.StringVal("1.16.0"), "state": cty.StringVal("present"), "installed_version": cty.StringVal("1.16.0"), "id": cty.StringVal("x"), "on_remove": cty.StringVal("forget")})
	plan := func(p, n cty.Value) providers.PlanResourceChangeResponse {
		return planPip(providers.PlanResourceChangeRequest{PriorState: p, ProposedNewState: n, Config: n})
	}
	if got := plan(prior, prior).PlannedState.GetAttr("installed_version"); !got.RawEquals(cty.StringVal("1.16.0")) {
		t.Fatalf("settled plan: %#v", got)
	}
	drifted := pipObj(map[string]cty.Value{"version": cty.StringVal("1.16.0"), "state": cty.StringVal("present"), "installed_version": cty.StringVal("1.15.0"), "id": cty.StringVal("x"), "on_remove": cty.StringVal("forget")})
	if got := plan(drifted, prior).PlannedState.GetAttr("installed_version"); got.IsKnown() {
		t.Fatalf("drifted plan: %#v", got)
	}
	moved := plan(prior, pipObj(map[string]cty.Value{"venv": cty.StringVal("/opt/w"), "version": cty.StringVal("1.16.0"), "state": cty.StringVal("present"), "id": cty.StringVal("x"), "on_remove": cty.StringVal("forget")}))
	if len(moved.RequiresReplace) != 1 {
		t.Fatalf("moving the venv should replace: %v", moved.RequiresReplace)
	}
}

// Refresh reads a present step without its newest version, so a switch to
// latest has to plan a change, and what apply then records must fit the plan.
func TestPipPresentToLatest(t *testing.T) {
	prior := pipObj(map[string]cty.Value{"state": cty.StringVal("present"), "installed_version": cty.StringVal("1.15.0"), "id": cty.StringVal("x"), "on_remove": cty.StringVal("forget")})
	config := pipObj(map[string]cty.Value{"state": cty.StringVal("latest"), "id": cty.StringVal("x"), "on_remove": cty.StringVal("forget")})
	planned := planPip(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: config, Config: config}).PlannedState
	if got := planned.GetAttr("installed_version"); got.IsKnown() {
		t.Fatalf("turning to latest before the newest is read should plan a change: %#v", got)
	}
	final := pipState(planned, pip.Actual{Installed: true, Version: "1.16.0", Candidate: "1.16.0"})
	for _, err := range objchange.AssertObjectCompatible(pipSchema().Block, planned, final) {
		t.Errorf("apply result doesn't fit the plan: %v", err)
	}
	again := planPip(providers.PlanResourceChangeRequest{PriorState: final, ProposedNewState: config, Config: config}).PlannedState
	if !again.GetAttr("installed_version").RawEquals(cty.StringVal("1.16.0")) || !again.GetAttr("latest_version").RawEquals(cty.StringVal("1.16.0")) {
		t.Fatalf("plan after the upgrade should be settled: %#v", again)
	}
}

// Refresh reads no newest version for a step that isn't latest, so turning
// away from latest must not plan the old one as kept.
func TestPipLatestToPresent(t *testing.T) {
	prior := pipObj(map[string]cty.Value{"state": cty.StringVal("latest"), "installed_version": cty.StringVal("1.16.0"), "latest_version": cty.StringVal("1.16.0"), "id": cty.StringVal("x"), "on_remove": cty.StringVal("forget")})
	for _, pin := range []cty.Value{cty.NullVal(cty.String), cty.StringVal("1.16.0")} {
		config := pipObj(map[string]cty.Value{"state": cty.StringVal("present"), "version": pin, "id": cty.StringVal("x"), "on_remove": cty.StringVal("forget")})
		planned := planPip(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: config, Config: config}).PlannedState
		final := pipState(planned, pip.Actual{Installed: true, Version: "1.16.0"})
		for _, err := range objchange.AssertObjectCompatible(pipSchema().Block, planned, final) {
			t.Errorf("pin %#v: apply result doesn't fit the plan: %v", pin, err)
		}
		again := planPip(providers.PlanResourceChangeRequest{PriorState: final, ProposedNewState: config, Config: config}).PlannedState
		if !again.RawEquals(final) {
			t.Errorf("pin %#v: plan after apply should be settled:\n%#v\n%#v", pin, again, final)
		}
	}
}

// Leaving state out means present, even after an apply recorded latest:
// the proposed state carries the prior value, so plan reads the config.
func TestPipStateLeftOut(t *testing.T) {
	plan := func(prior, config cty.Value) cty.Value {
		proposed := objchange.ProposedNew(pipSchema().Block, prior, config)
		return planPip(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: proposed, Config: config}).PlannedState
	}
	config := pipObj(nil)
	if got := plan(cty.NullVal(config.Type()), config).GetAttr("state"); !got.RawEquals(cty.StringVal("present")) {
		t.Fatalf("create: state %#v", got)
	}
	latest := pipObj(map[string]cty.Value{"state": cty.StringVal("latest"), "installed_version": cty.StringVal("1.16.0"), "latest_version": cty.StringVal("1.16.0"), "id": cty.StringVal("x"), "on_remove": cty.StringVal("forget")})
	planned := plan(latest, config)
	if got := planned.GetAttr("state"); !got.RawEquals(cty.StringVal("present")) {
		t.Fatalf("latest, then state left out: state %#v", got)
	}
	final := pipState(planned, pip.Actual{Installed: true, Version: "1.16.0"})
	for _, err := range objchange.AssertObjectCompatible(pipSchema().Block, planned, final) {
		t.Errorf("apply result doesn't fit the plan: %v", err)
	}
	if again := plan(final, config); !again.RawEquals(final) {
		t.Errorf("plan after apply should be settled:\n%#v\n%#v", again, final)
	}
	present := pipObj(map[string]cty.Value{"state": cty.StringVal("present"), "installed_version": cty.StringVal("1.16.0"), "id": cty.StringVal("203.0.113.10:pip:/opt/v:six"), "on_remove": cty.StringVal("forget")})
	if again := plan(present, config); !again.RawEquals(present) {
		t.Errorf("present, then state left out, should plan no change:\n%#v\n%#v", again, present)
	}
}

func TestPipValidate(t *testing.T) {
	for _, bad := range []map[string]cty.Value{
		{"name": cty.StringVal("six==1")},
		{"venv": cty.StringVal("venv")},
		{"user": cty.StringVal("no such user")},
		{"state": cty.StringVal("forcereinstall")},
		{"on_remove": cty.StringVal("explode")},
	} {
		if !validatePip(pipObj(bad)).HasErrors() {
			t.Errorf("accepted %v", bad)
		}
	}
	if d := validatePip(pipObj(nil)); d.HasErrors() {
		t.Error(d.Err())
	}
}

// Venv, version and state errors point at their own attribute, not name.
func TestPipValidateNamesTheAttribute(t *testing.T) {
	for want, bad := range map[string]map[string]cty.Value{
		"name":    {"name": cty.StringVal("six==1")},
		"venv":    {"venv": cty.StringVal("venv")},
		"state":   {"state": cty.StringVal("installed")},
		"version": {"version": cty.StringVal(">=1")},
	} {
		d := validatePip(pipObj(bad))
		if len(d) != 1 || !tfdiags.GetAttribute(d[0]).Equals(cty.GetAttrPath(want)) {
			t.Errorf("%s: %v", want, d.Err())
		}
	}
}
