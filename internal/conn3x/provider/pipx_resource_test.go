// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/modules/pipx"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
	"github.com/opentofu/opentofu/internal/plans/objchange"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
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
		return planPipx(providers.PlanResourceChangeRequest{PriorState: p, ProposedNewState: n, Config: n})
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
		planned := planPipx(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: config, Config: config}).PlannedState
		final := pipxState(planned, pipx.Actual{Installed: true, Version: "6.1"})
		for _, err := range objchange.AssertObjectCompatible(pipxSchema().Block, planned, final) {
			t.Errorf("pin %#v: apply result doesn't fit the plan: %v", pin, err)
		}
		again := planPipx(providers.PlanResourceChangeRequest{PriorState: final, ProposedNewState: config, Config: config}).PlannedState
		if !again.RawEquals(final) {
			t.Errorf("pin %#v: plan after apply should be settled:\n%#v\n%#v", pin, again, final)
		}
	}
}

// Leaving state out means present, even after an apply recorded latest:
// the proposed state carries the prior value, so plan reads the config.
func TestPipxStateLeftOut(t *testing.T) {
	plan := func(prior, config cty.Value) cty.Value {
		proposed := objchange.ProposedNew(pipxSchema().Block, prior, config)
		return planPipx(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: proposed, Config: config}).PlannedState
	}
	config := pipxObj(nil)
	if got := plan(cty.NullVal(config.Type()), config).GetAttr("state"); !got.RawEquals(cty.StringVal("present")) {
		t.Fatalf("create: state %#v", got)
	}
	latest := pipxObj(map[string]cty.Value{"state": cty.StringVal("latest"), "installed_version": cty.StringVal("6.1"), "latest_version": cty.StringVal("6.1"), "id": cty.StringVal("x"), "on_remove": cty.StringVal("forget")})
	planned := plan(latest, config)
	if got := planned.GetAttr("state"); !got.RawEquals(cty.StringVal("present")) {
		t.Fatalf("latest, then state left out: state %#v", got)
	}
	final := pipxState(planned, pipx.Actual{Installed: true, Version: "6.1"})
	for _, err := range objchange.AssertObjectCompatible(pipxSchema().Block, planned, final) {
		t.Errorf("apply result doesn't fit the plan: %v", err)
	}
	if again := plan(final, config); !again.RawEquals(final) {
		t.Errorf("plan after apply should be settled:\n%#v\n%#v", again, final)
	}
	present := pipxObj(map[string]cty.Value{"state": cty.StringVal("present"), "installed_version": cty.StringVal("6.1"), "id": cty.StringVal("203.0.113.10:pipx::black"), "on_remove": cty.StringVal("forget")})
	if again := plan(present, config); !again.RawEquals(present) {
		t.Errorf("present, then state left out, should plan no change:\n%#v\n%#v", again, present)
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

// Version and state errors point at their own attribute, not name.
func TestPipxValidateNamesTheAttribute(t *testing.T) {
	for want, bad := range map[string]map[string]cty.Value{
		"name":    {"name": cty.StringVal("black[d]")},
		"state":   {"state": cty.StringVal("installed")},
		"version": {"version": cty.StringVal(">=24")},
	} {
		d := validatePipx(pipxObj(bad))
		if len(d) != 1 || !tfdiags.GetAttribute(d[0]).Equals(cty.GetAttrPath(want)) {
			t.Errorf("%s: %v", want, d.Err())
		}
	}
}

// whoRunner answers id -un with the login's name.
type whoRunner struct{ name string }

func (r whoRunner) Run(_ context.Context, cmd string, _ []byte) (ssh.Result, error) {
	if cmd == "id -un" {
		return ssh.Result{Stdout: []byte(r.name + "\n")}, nil
	}
	return ssh.Result{ExitCode: 1}, nil
}

// An unset user and the login's own name lock the same pipx; another
// user's is apart.
func TestPipxLockKey(t *testing.T) {
	key := func(user string) string {
		t.Helper()
		k, err := pipxLockKey(context.Background(), whoRunner{"deploy"}, pipx.Desired{Name: "black", User: user})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	if key("") != key("deploy") || key("") == key("app") {
		t.Fatalf("unset %q, deploy %q, app %q", key(""), key("deploy"), key("app"))
	}
}
