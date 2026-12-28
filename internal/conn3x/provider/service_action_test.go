// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"testing"

	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/opentofu/opentofu/internal/providers"
)

func actionObj(attrs map[string]cty.Value) cty.Value {
	ty := serviceActionSchema().Block.ImpliedType()
	vals := map[string]cty.Value{}
	for name, at := range ty.AttributeTypes() {
		vals[name] = cty.NullVal(at)
	}
	sshVals := map[string]cty.Value{}
	for name, at := range ty.AttributeType("ssh").AttributeTypes() {
		sshVals[name] = cty.NullVal(at)
	}
	sshVals["host"], sshVals["user"] = cty.StringVal("203.0.113.10"), cty.StringVal("root")
	vals["ssh"] = cty.ObjectVal(sshVals)
	for k, v := range attrs {
		vals[k] = v
	}
	return cty.ObjectVal(vals)
}

func planAction(prior, cfg cty.Value) providers.PlanResourceChangeResponse {
	proposed := cfg
	if !prior.IsNull() {
		vals := cfg.AsValueMap()
		for _, n := range []string{"id", "action"} {
			if vals[n].IsNull() {
				vals[n] = prior.GetAttr(n)
			}
		}
		proposed = cty.ObjectVal(vals)
	}
	return planServiceAction(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: proposed, Config: cfg})
}

func TestServiceActionDefaultsToRestart(t *testing.T) {
	cfg := actionObj(map[string]cty.Value{"name": cty.StringVal("nginx"), "triggers": cty.StringVal("a")})
	planned := planAction(cty.NullVal(cfg.Type()), cfg).PlannedState
	if !planned.GetAttr("action").RawEquals(cty.StringVal("restart")) {
		t.Fatalf("action = %#v", planned.GetAttr("action"))
	}
}

func TestServiceActionReplacesWhenTriggersChange(t *testing.T) {
	prior := actionObj(map[string]cty.Value{"id": cty.StringVal("x"), "name": cty.StringVal("nginx"), "action": cty.StringVal("restart"), "triggers": cty.StringVal("a")})
	same := planAction(prior, actionObj(map[string]cty.Value{"name": cty.StringVal("nginx"), "triggers": cty.StringVal("a")}))
	if len(same.RequiresReplace) != 0 {
		t.Fatalf("unchanged triggers planned a replace: %v", same.RequiresReplace)
	}
	changed := planAction(prior, actionObj(map[string]cty.Value{"name": cty.StringVal("nginx"), "triggers": cty.StringVal("b")}))
	if len(changed.RequiresReplace) != 1 {
		t.Fatalf("changed triggers did not plan a replace: %v", changed.RequiresReplace)
	}
	unknown := planAction(prior, actionObj(map[string]cty.Value{"name": cty.StringVal("nginx"), "triggers": cty.UnknownVal(cty.String)}))
	if len(unknown.RequiresReplace) != 1 {
		t.Fatal("unknown triggers did not plan a replace")
	}
}

func TestServiceActionValidate(t *testing.T) {
	for name, c := range map[string]struct {
		vals map[string]cty.Value
		bad  bool
	}{
		"bad action":              {map[string]cty.Value{"name": cty.StringVal("nginx"), "action": cty.StringVal("bounce")}, true},
		"start":                   {map[string]cty.Value{"name": cty.StringVal("backup"), "action": cty.StringVal("start")}, false},
		"try-restart":             {map[string]cty.Value{"name": cty.StringVal("nginx"), "action": cty.StringVal("try-restart")}, false},
		"try-reload":              {map[string]cty.Value{"name": cty.StringVal("nginx"), "action": cty.StringVal("try-reload")}, false},
		"daemon-reload":           {map[string]cty.Value{"action": cty.StringVal("daemon-reload")}, false},
		"daemon-reload, a name":   {map[string]cty.Value{"name": cty.StringVal("nginx"), "action": cty.StringVal("daemon-reload")}, true},
		"restart, no name":        {map[string]cty.Value{}, true},
		"reset_failed, restart":   {map[string]cty.Value{"name": cty.StringVal("jenkins"), "reset_failed": cty.True}, false},
		"reset_failed, start":     {map[string]cty.Value{"name": cty.StringVal("jenkins"), "action": cty.StringVal("start"), "reset_failed": cty.True}, false},
		"reset_failed, reload":    {map[string]cty.Value{"name": cty.StringVal("jenkins"), "action": cty.StringVal("reload"), "reset_failed": cty.True}, true},
		"reset_failed false, any": {map[string]cty.Value{"name": cty.StringVal("jenkins"), "action": cty.StringVal("reload"), "reset_failed": cty.False}, false},
		"restarts set by hand":    {map[string]cty.Value{"name": cty.StringVal("falco"), "action": cty.StringVal("reload"), "restarts": cty.EmptyTupleVal}, true},
		"restarts on a handler":   {map[string]cty.Value{"name": cty.StringVal("falco"), "action": cty.StringVal("reload"), "restarts": cty.EmptyTupleVal, "handler": cty.StringVal("app__reload")}, false},
		"restarts unknown":        {map[string]cty.Value{"name": cty.StringVal("falco"), "action": cty.StringVal("reload"), "restarts": cty.DynamicVal}, false},
		"handler unknown":         {map[string]cty.Value{"name": cty.StringVal("falco"), "action": cty.StringVal("reload"), "restarts": cty.EmptyTupleVal, "handler": cty.UnknownVal(cty.String)}, false},
		"hand-set, partly known":  {map[string]cty.Value{"name": cty.StringVal("falco"), "action": cty.StringVal("reload"), "restarts": cty.TupleVal([]cty.Value{cty.DynamicVal})}, true},
	} {
		if got := validateServiceAction(actionObj(c.vals)).HasErrors(); got != c.bad {
			t.Errorf("%s: errors = %v, want %v", name, got, c.bad)
		}
	}
}

// Handlers used to watch whole step objects and now watch their revisions.
// State from before has no revisions yet, so the first plan after upgrading
// must not fire every handler.
func TestServiceActionUpgradeDoesNotFire(t *testing.T) {
	step := cty.ObjectVal(map[string]cty.Value{"id": cty.StringVal("h:/etc/a"), "sha256": cty.StringVal("x")})
	prior := actionObj(map[string]cty.Value{
		"id": cty.StringVal("x"), "name": cty.StringVal("nginx"), "action": cty.StringVal("restart"),
		"triggers": cty.TupleVal([]cty.Value{step, cty.ObjectVal(map[string]cty.Value{"h/one": step})}),
	})
	now := cty.TupleVal([]cty.Value{cty.NullVal(cty.String), cty.ObjectVal(map[string]cty.Value{"h/one": cty.NullVal(cty.String)})})
	if resp := planAction(prior, actionObj(map[string]cty.Value{"name": cty.StringVal("nginx"), "triggers": now})); len(resp.RequiresReplace) != 0 {
		t.Fatalf("upgrade planned a replace: %v", resp.RequiresReplace)
	}
	changed := cty.TupleVal([]cty.Value{cty.UnknownVal(cty.String), cty.ObjectVal(map[string]cty.Value{"h/one": cty.NullVal(cty.String)})})
	if resp := planAction(prior, actionObj(map[string]cty.Value{"name": cty.StringVal("nginx"), "triggers": changed})); len(resp.RequiresReplace) != 1 {
		t.Fatal("a real change right after upgrading did not plan a replace")
	}
}

// A looping step's instance fires its handler when it's added or its
// revision changes, and when it leaves for_each only if its removal
// deleted something (#1570).
func TestServiceActionRemovedInstance(t *testing.T) {
	inst := func(rev, onRemove string) cty.Value {
		return cty.ObjectVal(map[string]cty.Value{"revision": cty.StringVal(rev), "on_remove": cty.StringVal(onRemove)})
	}
	triggers := func(insts map[string]cty.Value) cty.Value {
		// A plain step's revision sits beside the looping step's instances.
		return cty.TupleVal([]cty.Value{cty.StringVal("plain"), cty.ObjectVal(insts)})
	}
	prior := map[string]cty.Value{"h/a": inst("1", "forget"), "h/b": inst("2", "forget"), "h/c": inst("3", "delete")}
	without := func(k string) map[string]cty.Value {
		m := map[string]cty.Value{}
		for key, v := range prior {
			if key != k {
				m[key] = v
			}
		}
		return m
	}
	with := func(k string, v cty.Value) map[string]cty.Value {
		m := without(k)
		m[k] = v
		return m
	}
	for name, c := range map[string]struct {
		prior, now cty.Value
		fire       bool
	}{
		"unchanged":              {triggers(prior), triggers(prior), false},
		"forget removed":         {triggers(prior), triggers(without("h/b")), false},
		"delete removed":         {triggers(prior), triggers(without("h/c")), true},
		"revision changed":       {triggers(prior), triggers(with("h/a", inst("9", "forget"))), true},
		"added":                  {triggers(prior), triggers(with("h/d", inst("4", "forget"))), true},
		"plain step changed":     {triggers(prior), cty.TupleVal([]cty.Value{cty.StringVal("other"), cty.ObjectVal(prior)}), true},
		"on_remove alone":        {triggers(prior), triggers(with("h/b", inst("2", "delete"))), false},
		"when false, forget":     {triggers(map[string]cty.Value{"h": inst("1", "forget")}), triggers(map[string]cty.Value{}), false},
		"when false, delete":     {triggers(map[string]cty.Value{"h": inst("1", "delete")}), triggers(map[string]cty.Value{}), true},
		"bare revisions, same":   {triggers(map[string]cty.Value{"h/a": cty.StringVal("1")}), triggers(map[string]cty.Value{"h/a": inst("1", "delete")}), false},
		"bare revision removed":  {triggers(map[string]cty.Value{"h/a": cty.StringVal("1"), "h/b": cty.StringVal("2")}), triggers(map[string]cty.Value{"h/a": inst("1", "forget")}), true},
		"bare revision changed":  {triggers(map[string]cty.Value{"h/a": cty.StringVal("1")}), triggers(map[string]cty.Value{"h/a": inst("2", "forget")}), true},
		"unknown revision added": {triggers(prior), triggers(with("h/d", cty.ObjectVal(map[string]cty.Value{"revision": cty.UnknownVal(cty.String), "on_remove": cty.StringVal("forget")}))), true},
	} {
		p := actionObj(map[string]cty.Value{"id": cty.StringVal("x"), "name": cty.StringVal("nginx"), "action": cty.StringVal("reload"), "triggers": c.prior})
		resp := planAction(p, actionObj(map[string]cty.Value{"name": cty.StringVal("nginx"), "triggers": c.now}))
		if got := len(resp.RequiresReplace) == 1; got != c.fire {
			t.Errorf("%s: replace = %v, want %v", name, got, c.fire)
		}
	}
}

// State from before revisions existed holds whole step objects; against
// instances that record on_remove and have no revision yet, the first plan
// after upgrading must still not fire.
func TestServiceActionUpgradeToRemovalDoesNotFire(t *testing.T) {
	step := cty.ObjectVal(map[string]cty.Value{"id": cty.StringVal("h:/etc/a"), "sha256": cty.StringVal("x")})
	prior := actionObj(map[string]cty.Value{
		"id": cty.StringVal("x"), "name": cty.StringVal("nginx"), "action": cty.StringVal("restart"),
		"triggers": cty.TupleVal([]cty.Value{cty.ObjectVal(map[string]cty.Value{"h/one": step})}),
	})
	inst := cty.ObjectVal(map[string]cty.Value{"revision": cty.NullVal(cty.String), "on_remove": cty.StringVal("forget")})
	now := cty.TupleVal([]cty.Value{cty.ObjectVal(map[string]cty.Value{"h/one": inst})})
	if resp := planAction(prior, actionObj(map[string]cty.Value{"name": cty.StringVal("nginx"), "triggers": now})); len(resp.RequiresReplace) != 0 {
		t.Fatalf("upgrade planned a replace: %v", resp.RequiresReplace)
	}
}

// Only a create or a replace runs the action; an in-place update records
// state without touching the host.
func TestServiceActionInPlaceUpdateRunsNothing(t *testing.T) {
	prior := actionObj(map[string]cty.Value{"id": cty.StringVal("x"), "name": cty.StringVal("nginx"), "action": cty.StringVal("restart"), "triggers": cty.StringVal("a")})
	planned := actionObj(map[string]cty.Value{"id": cty.StringVal("x"), "name": cty.StringVal("nginx"), "action": cty.StringVal("reload"), "triggers": cty.StringVal("a")})
	// The ssh block points at nothing, so any attempt to connect fails.
	resp := applyServiceAction(ctx, providers.ApplyResourceChangeRequest{PriorState: prior, PlannedState: planned, Config: planned})
	if resp.Diagnostics.HasErrors() {
		t.Fatalf("in-place update tried to reach the host: %v", resp.Diagnostics.Err())
	}
}

// Handlers with serial = true restarting the same unit share one lock, so
// k3s on three servers restarts one host at a time and keeps etcd quorum.
func TestServiceActionSerialLockIsPerUnit(t *testing.T) {
	if serialLock("k3s") != serialLock("k3s.service") {
		t.Error("k3s and k3s.service got different locks")
	}
	if serialLock("k3s") == serialLock("nginx") {
		t.Error("different units share a lock")
	}
}

// A handler's triggers are keyed by notifier. Only a notifier whose
// revision changed fires, or one that's new or comes back from a flush's
// when with a revision this apply gave it. One that leaves, to a flush or
// with its notify, fires only if its removal deletes something. Triggers
// recorded before they were keyed fire only for a step this apply changed.
func TestHandlerFiresPerNotifier(t *testing.T) {
	str := cty.StringVal
	inst := func(rev, onRemove string) cty.Value {
		return cty.ObjectVal(map[string]cty.Value{"revision": str(rev), "on_remove": str(onRemove)})
	}
	obj := func(kv ...any) cty.Value {
		m := map[string]cty.Value{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1].(cty.Value)
		}
		return cty.ObjectVal(m)
	}
	const s1, s2, loop = "conn3x_file.app__s1", "conn3x_file.app__s2", "conn3x_file.app__loop"
	null := cty.NullVal(cty.String)
	for name, tc := range map[string]struct {
		prior, now cty.Value
		minted     string // a revision this apply gave a step
		want       bool
	}{
		"unchanged":                            {obj(s1, str("r1"), s2, str("r2")), obj(s1, str("r1"), s2, str("r2")), "", false},
		"a revision changed":                   {obj(s1, str("r1"), s2, str("r2")), obj(s1, str("r1"), s2, str("r3")), "r3", true},
		"a notifier left for a flush":          {obj(s1, str("r1"), s2, str("r2")), obj(s2, str("r2")), "", false},
		"a notify added, step unchanged":       {obj(s1, str("r1")), obj(s1, str("r1"), s2, str("r2")), "", false},
		"a notify added, step changed":         {obj(s1, str("r1")), obj(s1, str("r1"), s2, str("r2")), "r2", true},
		"a flush's when turned false":          {obj(s1, null), obj(s1, str("r1")), "", false},
		"a flush's when turned true":           {obj(s1, str("r1")), obj(s1, null), "", false},
		"an instance added":                    {obj(loop, obj("box/a", inst("r1", "forget"))), obj(loop, obj("box/a", inst("r1", "forget"), "box/b", inst("r2", "forget"))), "r2", true},
		"an instance forgotten":                {obj(loop, obj("box/a", inst("r1", "forget"), "box/b", inst("r2", "forget"))), obj(loop, obj("box/a", inst("r1", "forget"))), "", false},
		"an instance deleted":                  {obj(loop, obj("box/a", inst("r1", "forget"), "box/b", inst("r2", "delete"))), obj(loop, obj("box/a", inst("r1", "forget"))), "", true},
		"a deleting notifier left":             {obj(s1, str("r1"), loop, obj("box/b", inst("r2", "delete"))), obj(s1, str("r1")), "", true},
		"upgrade from a tuple":                 {cty.TupleVal([]cty.Value{str("r1"), str("r2")}), obj(s1, str("r1"), s2, str("r2")), "", false},
		"upgrade from a tuple, step changed":   {cty.TupleVal([]cty.Value{str("r1"), str("r2")}), obj(s1, str("r1"), s2, str("r3")), "r3", true},
		"upgrade from instance maps":           {cty.TupleVal([]cty.Value{obj("box/a", inst("r1", "forget"))}), obj(loop, obj("box/a", inst("r1", "forget"))), "", false},
		"upgrade from bare instance revisions": {cty.TupleVal([]cty.Value{obj("box/a", str("r1"))}), obj(loop, obj("box/a", inst("r1", "forget"))), "", false},
		"upgrade from whole step objects":      {cty.TupleVal([]cty.Value{obj("id", str("x"))}), obj(s1, str("r1")), "", false},
	} {
		p := &Provider{}
		if tc.minted != "" {
			p.minted(obj("revision", cty.UnknownVal(cty.String)), obj("revision", str(tc.minted)))
		}
		if got := p.handlerFires(tc.prior, tc.now); got != tc.want {
			t.Errorf("%s: fires = %v, want %v", name, got, tc.want)
		}
		// The same through holdBack, as an update of a handler.
		cfg := func(tr cty.Value) cty.Value { return obj("triggers", tr, "handler", str("app__h")) }
		held := p.holdBack(providers.ApplyResourceChangeRequest{PriorState: cfg(tc.prior), PlannedState: cfg(tc.now), Config: cfg(tc.now)})
		if held == tc.want {
			t.Errorf("%s: held back = %v", name, held)
		}
	}
}

// The plan says whether a handler runs (#1581): runs is true when a
// trigger fired with a known value, unknown while a notifier's revision
// is, and false when nothing that fires changed. A plan that says false
// never runs, whatever the apply then sees.
func TestHandlerPlanRuns(t *testing.T) {
	str := cty.StringVal
	inst := func(rev, onRemove string) cty.Value {
		return cty.ObjectVal(map[string]cty.Value{"revision": str(rev), "on_remove": str(onRemove)})
	}
	obj := func(kv ...any) cty.Value {
		m := map[string]cty.Value{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1].(cty.Value)
		}
		return cty.ObjectVal(m)
	}
	const s1, s2, loop = "conn3x_file.app__s1", "conn3x_file.app__s2", "conn3x_file.app__loop"
	unknown := cty.UnknownVal(cty.Bool)
	handler := str("app__h")
	for name, tc := range map[string]struct {
		prior, now cty.Value // triggers; a null prior is a create
		handler    cty.Value
		skipped    string // a revision a step only_if skips keeps
		undecided  string // a revision a step whose only_if isn't known keeps
		want       cty.Value
	}{
		"a notifier changes in this apply": {obj(s1, str("r1")), obj(s1, cty.UnknownVal(cty.String)), handler, "", "", unknown},
		"a deleting instance removed":      {obj(loop, obj("box/a", inst("r1", "forget"), "box/b", inst("r2", "delete"))), obj(loop, obj("box/a", inst("r1", "forget"))), handler, "", "", cty.True},
		"a re-run a failed apply left":     {obj(s1, str("r1")), obj(s1, str("r2")), handler, "", "", cty.True},
		"a forgotten instance removed":     {obj(loop, obj("box/a", inst("r1", "forget"), "box/b", inst("r2", "forget"))), obj(loop, obj("box/a", inst("r1", "forget"))), handler, "", "", cty.False},
		"a notifier moved behind a flush":  {obj(s1, str("r1"), s2, str("r2")), obj(s2, str("r2")), handler, "", "", cty.False},
		"a notify added, step unchanged":   {obj(s1, str("r1")), obj(s1, str("r1"), s2, str("r2")), handler, "", "", cty.False},
		"a fired step only_if skips":       {obj(s1, str("r1")), obj(s1, str("r2")), handler, "r2", "", cty.False},
		"a fired step only_if may skip":    {obj(s1, str("r1")), obj(s1, str("r2")), handler, "", "r2", unknown},
		"upgrade from a tuple":             {cty.TupleVal([]cty.Value{str("r1")}), obj(s1, str("r1")), handler, "", "", cty.False},
		"an action that isn't a handler":   {obj(s1, str("r1")), obj(s1, str("r1")), cty.NullVal(cty.String), "", "", cty.False},
		"a create":                         {cty.NilVal, obj(s1, str("r1")), handler, "", "", unknown},
	} {
		p := &Provider{}
		p.ran.skip(str(tc.skipped))
		p.ran.note(&p.ran.undecided, str(tc.undecided))
		cfg := actionObj(map[string]cty.Value{"name": str("app"), "triggers": tc.now, "handler": tc.handler})
		prior := cty.NullVal(cfg.Type())
		if tc.prior != cty.NilVal {
			prior = actionObj(map[string]cty.Value{"id": str("x"), "revision": str("h1"), "name": str("app"), "action": str("restart"), "triggers": tc.prior, "runs": cty.False})
		}
		plan := p.PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: "conn3x_service_action", PriorState: prior, ProposedNewState: planAction(prior, cfg).PlannedState, Config: cfg})
		if plan.Diagnostics.HasErrors() {
			t.Fatalf("%s: %v", name, plan.Diagnostics.Err())
		}
		runs := plan.PlannedState.GetAttr("runs")
		if !runs.RawEquals(tc.want) {
			t.Errorf("%s: runs = %#v, want %#v", name, runs, tc.want)
		}
		if rev := plan.PlannedState.GetAttr("revision"); runs.RawEquals(cty.False) && !rev.RawEquals(str("h1")) {
			t.Errorf("%s: a change that runs nothing plans revision %#v, want h1 kept", name, rev)
		}
		if prior.IsNull() {
			continue
		}
		// Apply with the plan: false holds it back, even where the apply
		// saw the step change; true runs it.
		p.minted(obj("revision", cty.UnknownVal(cty.String)), obj("revision", str("r2")))
		req := providers.ApplyResourceChangeRequest{TypeName: "conn3x_service_action", PriorState: prior, PlannedState: plan.PlannedState, Config: cfg}
		if ran := !p.holdBack(req) && actionRuns(req); runs.RawEquals(cty.False) && ran || runs.RawEquals(cty.True) && !ran {
			t.Errorf("%s: plan says runs = %#v, apply runs = %v", name, runs, ran)
		}
	}
}

// A plan that changes nothing keeps runs as state has it, so it shows no
// change; refresh sets it to false, so a run shows as false -> true.
func TestHandlerRunsStateAndRefresh(t *testing.T) {
	cfg := actionObj(map[string]cty.Value{"name": cty.StringVal("app"), "triggers": cty.StringVal("r1"), "handler": cty.StringVal("app__h")})
	for _, was := range []cty.Value{cty.True, cty.False, cty.NullVal(cty.Bool)} {
		prior := actionObj(map[string]cty.Value{"id": cty.StringVal("203.0.113.10:service-action:app.service"), "revision": cty.StringVal("h1"), "name": cty.StringVal("app"), "action": cty.StringVal("restart"), "triggers": cty.StringVal("r1"), "runs": was})
		plan := (&Provider{}).PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: "conn3x_service_action", PriorState: prior, ProposedNewState: planAction(prior, cfg).PlannedState, Config: cfg})
		if !plan.PlannedState.RawEquals(prior) {
			t.Errorf("runs %#v: an unchanged handler plans %#v, want its prior state", was, plan.PlannedState)
		}
		// The upgrade, not the refresh, clears runs, so a refresh-only plan
		// finds no drift (#1602).
		if got := readServiceAction(ctx, providers.ReadResourceRequest{PriorState: prior}).NewState; !got.RawEquals(prior) {
			t.Errorf("runs %#v: refresh gives %#v, want state as it was", was, got)
		}
		for _, typ := range []string{"conn3x_service_action", "conn3x_command_action"} {
			schema := (&Provider{}).GetProviderSchema(ctx).ResourceTypes[typ].Block.ImpliedType()
			vals := map[string]cty.Value{}
			for name, at := range schema.AttributeTypes() {
				vals[name] = cty.NullVal(at)
			}
			vals["id"], vals["runs"] = cty.StringVal("203.0.113.10:action"), was
			raw, err := ctyjson.Marshal(cty.ObjectVal(vals), schema)
			if err != nil {
				t.Fatal(err)
			}
			up := (&Provider{}).UpgradeResourceState(ctx, providers.UpgradeResourceStateRequest{TypeName: typ, RawStateJSON: raw})
			if up.Diagnostics.HasErrors() {
				t.Fatalf("%s: %v", typ, up.Diagnostics.Err())
			}
			if got := up.UpgradedState.GetAttr("runs"); !got.RawEquals(cty.False) {
				t.Errorf("%s runs %#v: upgrade gives %#v, want false", typ, was, got)
			}
			if got := up.UpgradedState.GetAttr("id"); !got.RawEquals(vals["id"]) {
				t.Errorf("%s: upgrade lost id: %#v", typ, got)
			}
		}
	}

	// A new handler held back records that it didn't run.
	created := (&Provider{}).PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: "conn3x_service_action", PriorState: cty.NullVal(cfg.Type()), ProposedNewState: cfg, Config: cfg})
	if runs := created.PlannedState.GetAttr("runs"); runs.IsKnown() {
		t.Fatalf("a create plans runs = %#v, want unknown", runs)
	}
	resp := (&Provider{}).ApplyResourceChange(ctx, providers.ApplyResourceChangeRequest{TypeName: "conn3x_service_action", PriorState: cty.NullVal(cfg.Type()), PlannedState: created.PlannedState, Config: cfg})
	if resp.Diagnostics.HasErrors() || !resp.NewState.GetAttr("runs").RawEquals(cty.False) {
		t.Fatalf("held-back create: runs = %#v, %v", resp.NewState.GetAttr("runs"), resp.Diagnostics.Err())
	}
}

// A reload that a restart of the same unit before it in the same flush
// supersedes doesn't run: the plan says runs = false and the apply holds
// it back, as systemd merged the two jobs before handlers ran in order
// (#2424). restarts holds, per restart, its run on this host, if any.
func TestReloadAfterRestartDoesNotRun(t *testing.T) {
	str := cty.StringVal
	run := func(name string, runs cty.Value) cty.Value {
		return cty.ObjectVal(map[string]cty.Value{"box": cty.ObjectVal(map[string]cty.Value{"name": str(name), "runs": runs})})
	}
	none := cty.EmptyObjectVal // the restart has no run on this host
	unknown := cty.UnknownVal(cty.Bool)
	for name, tc := range map[string]struct {
		restarts cty.Value
		want     cty.Value // runs for a reload whose own triggers fired
	}{
		"no restart before it":         {cty.NullVal(cty.DynamicPseudoType), cty.True},
		"the same unit restarts":       {cty.TupleVal([]cty.Value{run("falco", cty.True)}), cty.False},
		"the same unit, with .service": {cty.TupleVal([]cty.Value{run("falco.service", cty.True)}), cty.False},
		"its restart doesn't run":      {cty.TupleVal([]cty.Value{run("falco", cty.False)}), cty.True},
		"a different unit restarts":    {cty.TupleVal([]cty.Value{run("nginx", cty.True)}), cty.True},
		"no restart on this host":      {cty.TupleVal([]cty.Value{none}), cty.True},
		"one of two restarts it":       {cty.TupleVal([]cty.Value{run("nginx", cty.True), run("falco", cty.True)}), cty.False},
		"not known yet":                {cty.TupleVal([]cty.Value{run("falco", unknown)}), unknown},
		"known for another unit only":  {cty.TupleVal([]cty.Value{run("nginx", unknown), run("falco", cty.True)}), cty.False},
	} {
		p := &Provider{}
		cfg := actionObj(map[string]cty.Value{"name": str("falco"), "action": str("reload"), "triggers": cty.ObjectVal(map[string]cty.Value{"conn3x_file.app__conf": str("r2")}), "handler": str("app__reload"), "restarts": tc.restarts})
		prior := actionObj(map[string]cty.Value{"id": str("x"), "revision": str("h1"), "name": str("falco"), "action": str("reload"), "triggers": cty.ObjectVal(map[string]cty.Value{"conn3x_file.app__conf": str("r1")}), "runs": cty.False})
		plan := p.PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: "conn3x_service_action", PriorState: prior, ProposedNewState: planAction(prior, cfg).PlannedState, Config: cfg})
		if plan.Diagnostics.HasErrors() {
			t.Fatalf("%s: %v", name, plan.Diagnostics.Err())
		}
		if got := plan.PlannedState.GetAttr("restarts"); !got.IsNull() {
			t.Errorf("%s: restarts is write-only, but the plan keeps %#v", name, got)
		}
		runs := plan.PlannedState.GetAttr("runs")
		if !runs.RawEquals(tc.want) {
			t.Errorf("%s: runs = %#v, want %#v", name, runs, tc.want)
		}
		if !runs.IsKnown() {
			continue
		}
		req := providers.ApplyResourceChangeRequest{TypeName: "conn3x_service_action", PriorState: prior, PlannedState: plan.PlannedState, Config: cfg}
		if ran := !p.holdBack(req) && actionRuns(req); ran != runs.True() {
			t.Errorf("%s: plan says runs = %#v, apply runs = %v", name, runs, ran)
		}
		// A new reload handler that a step changed for is held back too.
		p.minted(cty.ObjectVal(map[string]cty.Value{"revision": cty.UnknownVal(cty.String)}), cty.ObjectVal(map[string]cty.Value{"revision": str("r2")}))
		create := providers.ApplyResourceChangeRequest{TypeName: "conn3x_service_action", PriorState: cty.NullVal(cfg.Type()), PlannedState: plan.PlannedState, Config: cfg}
		if held := p.holdBack(create); held == runs.True() {
			t.Errorf("%s: a create is held back = %v, want %v", name, held, !runs.True())
		}
	}
	// A reload whose own triggers didn't fire stays false, known, while a
	// restart's runs isn't.
	cfg := actionObj(map[string]cty.Value{"name": str("falco"), "action": str("reload"), "triggers": cty.ObjectVal(map[string]cty.Value{"conn3x_file.app__conf": str("r1")}), "handler": str("app__reload"), "restarts": cty.TupleVal([]cty.Value{run("falco", unknown)})})
	prior := actionObj(map[string]cty.Value{"id": str("x"), "revision": str("h1"), "name": str("falco"), "action": str("reload"), "triggers": cty.ObjectVal(map[string]cty.Value{"conn3x_file.app__conf": str("r1")}), "runs": cty.False})
	if got := (&Provider{}).handlerRuns(prior, cfg, cfg.GetAttr("triggers")); !got.RawEquals(cty.False) {
		t.Errorf("an unfired reload with a restart not known yet: runs = %#v, want false", got)
	}
}

// restarts not shaped as a circuit sets it, as a hand-set one past
// validate would be, finds no restart and doesn't panic.
func TestRestartedFirstOddShapes(t *testing.T) {
	str := cty.StringVal
	entry := func(attrs map[string]cty.Value) cty.Value {
		return cty.TupleVal([]cty.Value{cty.ObjectVal(map[string]cty.Value{"box": cty.ObjectVal(attrs)})})
	}
	for name, restarts := range map[string]cty.Value{
		"runs a string":   entry(map[string]cty.Value{"name": str("falco"), "runs": str("yes")}),
		"runs a number":   entry(map[string]cty.Value{"name": str("falco"), "runs": cty.NumberIntVal(1)}),
		"name a number":   entry(map[string]cty.Value{"name": cty.NumberIntVal(1), "runs": cty.True}),
		"name a list":     entry(map[string]cty.Value{"name": cty.ListVal([]cty.Value{str("falco")}), "runs": cty.True}),
		"no runs":         entry(map[string]cty.Value{"name": str("falco")}),
		"no name":         entry(map[string]cty.Value{"runs": cty.True}),
		"a null entry":    cty.TupleVal([]cty.Value{cty.NullVal(cty.DynamicPseudoType)}),
		"a null object":   cty.TupleVal([]cty.Value{cty.NullVal(cty.Object(map[string]cty.Type{"name": cty.String, "runs": cty.Bool}))}),
		"null runs, name": entry(map[string]cty.Value{"name": cty.NullVal(cty.String), "runs": cty.NullVal(cty.Bool)}),
		"a bare string":   str("falco"),
	} {
		cfg := actionObj(map[string]cty.Value{"name": str("falco"), "action": str("reload"), "restarts": restarts})
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: panic: %v", name, r)
				}
			}()
			if got := restartedFirst(cfg); !got.RawEquals(cty.False) {
				t.Errorf("%s: restartedFirst = %#v, want false", name, got)
			}
		}()
	}
}
