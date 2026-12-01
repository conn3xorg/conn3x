// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/providers"
)

func (c commandTest) actionObj(attrs map[string]cty.Value) cty.Value {
	ty := commandActionSchema().Block.ImpliedType()
	vals := map[string]cty.Value{}
	for name, at := range ty.AttributeTypes() {
		vals[name] = cty.NullVal(at)
	}
	vals["ssh"] = c.conn
	for k, v := range attrs {
		vals[k] = v
	}
	return cty.ObjectVal(vals)
}

// actionCycle plans cfg against prior, and applies the plan as OpenTofu
// would: a replace as a create from no prior state.
func (c commandTest) actionCycle(prior, cfg cty.Value) (providers.PlanResourceChangeResponse, providers.ApplyResourceChangeResponse) {
	c.t.Helper()
	proposed := cfg
	if !prior.IsNull() {
		vals := cfg.AsValueMap()
		vals["id"] = prior.GetAttr("id")
		proposed = cty.ObjectVal(vals)
	}
	plan := planCommandAction(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: proposed, Config: cfg})
	if plan.Diagnostics.HasErrors() {
		c.t.Fatal(plan.Diagnostics.Err())
	}
	from := prior
	if len(plan.RequiresReplace) > 0 {
		from = cty.NullVal(cfg.Type())
	}
	return plan, applyCommandAction(ctx, providers.ApplyResourceChangeRequest{PriorState: from, PlannedState: plan.PlannedState, Config: cfg})
}

// A command handler runs on its first apply and when its triggers fire,
// and not on a plan that changes nothing, nor for an edit of the command
// alone, which waits for the next change it watches.
func TestCommandActionRunsOnlyWhenTriggersFire(t *testing.T) {
	c := commandTest{newFileTest(t)}
	log := filepath.Join(c.server.Dir, "runs.log")
	runs := func() int {
		b, _ := os.ReadFile(log)
		return strings.Count(string(b), "ran")
	}
	cmd := cty.StringVal("echo \"ran $WHO\" >> " + log)
	env := cty.MapVal(map[string]cty.Value{"WHO": cty.StringVal("handler")})
	cfg := c.actionObj(map[string]cty.Value{"command": cmd, "environment": env, "triggers": cty.TupleVal([]cty.Value{cty.StringVal("1")})})
	_, resp := c.actionCycle(cty.NullVal(cfg.Type()), cfg)
	if resp.Diagnostics.HasErrors() {
		t.Fatal(resp.Diagnostics.Err())
	}
	if runs() != 1 {
		t.Fatalf("runs = %d after create, want 1", runs())
	}
	if b, _ := os.ReadFile(log); !strings.Contains(string(b), "ran handler") {
		t.Fatalf("environment not exported: %q", b)
	}
	state := resp.NewState

	plan, resp := c.actionCycle(state, cfg)
	if len(plan.RequiresReplace) != 0 || resp.Diagnostics.HasErrors() || runs() != 1 {
		t.Fatalf("no-op plan: replace %v, runs %d, %v", plan.RequiresReplace, runs(), resp.Diagnostics.Err())
	}

	edited := c.actionObj(map[string]cty.Value{"command": cty.StringVal("echo ran edited >> " + log), "environment": env, "triggers": cfg.GetAttr("triggers")})
	plan, resp = c.actionCycle(state, edited)
	if len(plan.RequiresReplace) != 0 || resp.Diagnostics.HasErrors() || runs() != 1 {
		t.Fatalf("command edit alone: replace %v, runs %d, %v", plan.RequiresReplace, runs(), resp.Diagnostics.Err())
	}

	fired := c.actionObj(map[string]cty.Value{"command": cmd, "environment": env, "triggers": cty.TupleVal([]cty.Value{cty.StringVal("2")})})
	plan, resp = c.actionCycle(state, fired)
	if len(plan.RequiresReplace) != 1 || resp.Diagnostics.HasErrors() || runs() != 2 {
		t.Fatalf("changed trigger: replace %v, runs %d, %v", plan.RequiresReplace, runs(), resp.Diagnostics.Err())
	}
}

// Removing a looping step's instance fires a command handler only when the
// removal changed the host, as it does a service handler (#1570).
func TestCommandActionRemovedInstance(t *testing.T) {
	c := commandTest{newFileTest(t)}
	inst := func(rev, onRemove string) cty.Value {
		return cty.ObjectVal(map[string]cty.Value{"revision": cty.StringVal(rev), "on_remove": cty.StringVal(onRemove)})
	}
	both := cty.TupleVal([]cty.Value{cty.ObjectVal(map[string]cty.Value{"h/a": inst("1", "forget"), "h/b": inst("2", "delete")})})
	for name, tc := range map[string]struct {
		now  cty.Value
		fire bool
	}{
		"forget removed": {cty.TupleVal([]cty.Value{cty.ObjectVal(map[string]cty.Value{"h/b": inst("2", "delete")})}), false},
		"delete removed": {cty.TupleVal([]cty.Value{cty.ObjectVal(map[string]cty.Value{"h/a": inst("1", "forget")})}), true},
	} {
		prior := c.actionObj(map[string]cty.Value{"id": cty.StringVal("x"), "command": cty.StringVal("true"), "triggers": both})
		plan, _ := c.actionCycle(prior, c.actionObj(map[string]cty.Value{"command": cty.StringVal("true"), "triggers": tc.now}))
		if got := len(plan.RequiresReplace) == 1; got != tc.fire {
			t.Errorf("%s: replace = %v, want %v", name, got, tc.fire)
		}
	}
}

// A failed command fails the apply with its output and keeps the planned
// state, so OpenTofu taints the handler and the next apply runs it again.
func TestCommandActionFailureShowsOutput(t *testing.T) {
	c := commandTest{newFileTest(t)}
	cfg := c.actionObj(map[string]cty.Value{"command": cty.StringVal("echo 'exportfs: /srv/nope does not exist' >&2; exit 1"), "triggers": cty.StringVal("1")})
	_, resp := c.actionCycle(cty.NullVal(cfg.Type()), cfg)
	if !resp.Diagnostics.HasErrors() || !strings.Contains(resp.Diagnostics.Err().Error(), "/srv/nope does not exist") {
		t.Fatalf("diags = %v", resp.Diagnostics.Err())
	}
	if resp.NewState.IsNull() {
		t.Fatal("a failed create returned no state, so OpenTofu can't taint it")
	}
}

func TestCommandActionValidate(t *testing.T) {
	c := commandTest{newFileTest(t)}
	for name, tc := range map[string]struct {
		vals map[string]cty.Value
		bad  string
	}{
		"ok":            {map[string]cty.Value{"command": cty.StringVal("exportfs -ra")}, ""},
		"empty command": {map[string]cty.Value{"command": cty.StringVal("")}, "must not be empty"},
		"bad user":      {map[string]cty.Value{"command": cty.StringVal("true"), "user": cty.StringVal("-root")}, "account name"},
		"bad env":       {map[string]cty.Value{"command": cty.StringVal("true"), "environment": cty.MapVal(map[string]cty.Value{"1X": cty.StringVal("y")})}, "variable name"},
	} {
		diags := validateCommandAction(c.actionObj(tc.vals))
		if tc.bad == "" && diags.HasErrors() || tc.bad != "" && (!diags.HasErrors() || !strings.Contains(diags.Err().Error(), tc.bad)) {
			t.Errorf("%s: diags = %v, want %q", name, diags.Err(), tc.bad)
		}
	}
}
