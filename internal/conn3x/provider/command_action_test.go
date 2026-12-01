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

// A new handler runs only if a step it watches changed the host in the same
// apply (#1579): adding a handler, or a notify to one, to a circuit already
// applied runs nothing. A replace, which destroys the old one first in the
// same apply, runs as before, and so does an action that isn't a handler.
func TestCommandActionNewHandlerWaitsForAChange(t *testing.T) {
	c := commandTest{newFileTest(t)}
	log := filepath.Join(c.server.Dir, "runs.log")
	runs := func() int {
		b, _ := os.ReadFile(log)
		return strings.Count(string(b), "ran")
	}
	cmd := cty.StringVal("echo ran >> " + log)
	create := func(p *Provider, triggers, handler cty.Value) {
		t.Helper()
		cfg := c.actionObj(map[string]cty.Value{"command": cmd, "triggers": triggers, "handler": handler})
		plan := planCommandAction(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(cfg.Type()), ProposedNewState: cfg, Config: cfg})
		if want := handlerName(cfg); string(plan.PlannedPrivate) != want || !plan.PlannedState.GetAttr("handler").IsNull() {
			t.Fatalf("plan: private %q, want %q; planned handler %#v, want null", plan.PlannedPrivate, want, plan.PlannedState.GetAttr("handler"))
		}
		resp := p.ApplyResourceChange(ctx, providers.ApplyResourceChangeRequest{TypeName: "conn3x_command_action", PriorState: cty.NullVal(cfg.Type()), PlannedState: plan.PlannedState, Config: cfg})
		if resp.Diagnostics.HasErrors() {
			t.Fatal(resp.Diagnostics.Err())
		}
	}
	unchanged := cty.TupleVal([]cty.Value{cty.StringVal("from-an-earlier-apply")})
	cmdName := cty.StringVal("app__cmd")

	// Every trigger was known at plan: nothing it watches changes.
	create(&Provider{}, unchanged, cmdName)
	if runs() != 0 {
		t.Fatalf("a new handler watching unchanged steps ran: runs = %d", runs())
	}

	// A notifier's revision was unknown at plan, and the apply gave it one.
	p := &Provider{}
	step := cty.ObjectVal(map[string]cty.Value{"revision": cty.UnknownVal(cty.String)})
	applied := cty.ObjectVal(map[string]cty.Value{"revision": cty.StringVal("minted")})
	p.minted(step, applied)
	create(p, cty.TupleVal([]cty.Value{unchanged.Index(cty.NumberIntVal(0)), cty.StringVal("minted")}), cmdName)
	if runs() != 1 {
		t.Fatalf("a new handler watching a step that changed didn't run: runs = %d", runs())
	}

	// A replace, such as a tainted handler's retry, destroys the old one
	// first, its plan naming the handler in private data, then creates it
	// with triggers known: it runs. Another handler's destroy on the same
	// host, as a replace or a rename, doesn't let a new one through.
	destroy := func(p *Provider, name string) {
		t.Helper()
		old := c.actionObj(map[string]cty.Value{"id": cty.StringVal("x"), "command": cmd, "triggers": unchanged})
		if resp := p.ApplyResourceChange(ctx, providers.ApplyResourceChangeRequest{TypeName: "conn3x_command_action", PriorState: old, PlannedState: cty.NullVal(old.Type()), PlannedPrivate: []byte(name)}); resp.Diagnostics.HasErrors() {
			t.Fatal(resp.Diagnostics.Err())
		}
	}
	p = &Provider{}
	destroy(p, "app__other")
	create(p, unchanged, cmdName)
	if runs() != 1 {
		t.Fatalf("another handler's replace let a new one run: runs = %d", runs())
	}
	p = &Provider{}
	destroy(p, "")
	create(p, unchanged, cmdName)
	if runs() != 1 {
		t.Fatalf("a removed handler let a new one run: runs = %d", runs())
	}
	// The same handler's run at a flush has a name of its own.
	p = &Provider{}
	destroy(p, cmdName.AsString()+"@ready")
	create(p, unchanged, cmdName)
	if runs() != 1 {
		t.Fatalf("the replace of a run at a flush let the run at the end through: runs = %d", runs())
	}
	p = &Provider{}
	destroy(p, cmdName.AsString())
	create(p, unchanged, cmdName)
	if runs() != 2 {
		t.Fatalf("a replaced handler didn't run: runs = %d", runs())
	}

	// An action a circuit's handler didn't lower to runs on create.
	create(&Provider{}, unchanged, cty.NullVal(cty.String))
	if runs() != 3 {
		t.Fatalf("a new command action that isn't a handler didn't run: runs = %d", runs())
	}
}

// A handler isn't replaced when its triggers fire: it plans an update, which
// runs it. State takes the new triggers only after a run succeeds, so a run
// that fails fires again on the next plan, as one an earlier handler's
// failure kept from happening does, its update never applied.
func TestCommandActionHandlerRunsInPlace(t *testing.T) {
	c := commandTest{newFileTest(t)}
	log := filepath.Join(c.server.Dir, "runs.log")
	runs := func() int {
		b, _ := os.ReadFile(log)
		return strings.Count(string(b), "ran")
	}
	name := cty.StringVal("app__cmd")
	cfgWith := func(command string, triggers ...string) cty.Value {
		var vals []cty.Value
		for _, tr := range triggers {
			vals = append(vals, cty.StringVal(tr))
		}
		return c.actionObj(map[string]cty.Value{"command": cty.StringVal(command), "triggers": cty.TupleVal(vals), "handler": name})
	}
	ok := "echo ran >> " + log
	prior := cfgWith(ok, "r1")
	vals := prior.AsValueMap()
	created := planCommandAction(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(prior.Type()), ProposedNewState: prior, Config: prior})
	vals["id"], vals["revision"], vals["handler"] = created.PlannedState.GetAttr("id"), cty.StringVal("h1"), cty.NullVal(cty.String)
	prior = cty.ObjectVal(vals)
	update := func(p *Provider, cfg cty.Value) providers.ApplyResourceChangeResponse {
		t.Helper()
		proposed := cfg.AsValueMap()
		proposed["id"], proposed["revision"] = prior.GetAttr("id"), prior.GetAttr("revision")
		plan := p.PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: "conn3x_command_action", PriorState: prior, ProposedNewState: cty.ObjectVal(proposed), Config: cfg})
		if plan.Diagnostics.HasErrors() || len(plan.RequiresReplace) != 0 {
			t.Fatalf("plan: replace %v, %v", plan.RequiresReplace, plan.Diagnostics.Err())
		}
		return p.ApplyResourceChange(ctx, providers.ApplyResourceChangeRequest{TypeName: "conn3x_command_action", PriorState: prior, PlannedState: plan.PlannedState, Config: cfg})
	}

	// State from before, when handlers were replaced to run, plans no
	// change: handler is write-only, so neither side holds it.
	same := cfgWith(ok, "r1")
	proposed := same.AsValueMap()
	proposed["id"], proposed["revision"] = prior.GetAttr("id"), prior.GetAttr("revision")
	if plan := (&Provider{}).PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: "conn3x_command_action", PriorState: prior, ProposedNewState: cty.ObjectVal(proposed), Config: same}); !plan.PlannedState.RawEquals(prior) {
		t.Fatalf("an unchanged handler plans %#v, want its prior state", plan.PlannedState)
	}

	// Editing the command alone records it and runs nothing.
	if resp := update(&Provider{}, cfgWith("echo ran edited >> "+log, "r1")); resp.Diagnostics.HasErrors() || runs() != 0 {
		t.Fatalf("command edit: runs %d, %v", runs(), resp.Diagnostics.Err())
	}
	// A trigger that differs from what state recorded fires, though nothing
	// changed in this apply: a run an earlier apply never got to.
	if resp := update(&Provider{}, cfgWith(ok, "r2")); resp.Diagnostics.HasErrors() || runs() != 1 {
		t.Fatalf("fired update: runs %d, %v", runs(), resp.Diagnostics.Err())
	} else if !resp.NewState.GetAttr("triggers").RawEquals(cty.TupleVal([]cty.Value{cty.StringVal("r2")})) {
		t.Fatalf("a run that succeeded didn't record its triggers: %#v", resp.NewState.GetAttr("triggers"))
	}
	// A step only_if skipped fires nothing.
	p := &Provider{}
	p.ran.skip(cty.StringVal("skip:1"))
	if update(p, cfgWith(ok, "r1", "skip:1")); runs() != 1 {
		t.Fatalf("a skipped step ran the handler: runs %d", runs())
	}
	// A run that fails keeps the triggers it last ran for.
	resp := update(&Provider{}, cfgWith("echo ran >> "+log+"; exit 1", "r3"))
	if !resp.Diagnostics.HasErrors() || runs() != 2 {
		t.Fatalf("failing update: runs %d, %v", runs(), resp.Diagnostics.Err())
	}
	if !resp.NewState.RawEquals(prior) {
		t.Fatalf("a failed run's state = %#v, want the prior state", resp.NewState)
	}
}
