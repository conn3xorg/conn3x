// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"maps"
	"strings"
	"sync"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/plans/objchange"
	"github.com/opentofu/opentofu/internal/providers"
)

// only_if is a step's condition that may not be known until the apply,
// such as the exit code of a probe that reads the host after earlier steps
// changed it. when can't take one: it decides which instances exist, and
// that has to be known at plan.
//
// Every Linux and Windows step type takes it. The resource types don't see
// it: this layer strips only_if and skipped before calling them and puts
// skipped back on what they return.
//
// At apply, a step whose only_if is true runs as usual. One whose only_if
// is false does nothing on the host. If it never ran, or would change
// something were it to run, it's recorded as skipped: its arguments and
// skipped = true, with nothing read from the host and its revision kept, so
// what watches the revision doesn't fire. A skipped step owns nothing, so
// refresh doesn't read it and removing it touches nothing; when only_if
// turns true it runs as a first run. A step that ran and is still in line
// stays as it is while only_if is false, so a probe that now says "no need"
// doesn't make the next plan change it.
//
// While only_if isn't known, a step in line plans no change (it would do
// nothing either way), and any other plans as it would run, with skipped
// and everything it reads from the host left unknown: the plan says the
// step may change.
//
// only_if is write-only, so state doesn't keep the answer: stored, the
// probe flipping from "missing" to "there" after an install would show as
// a change on the next plan.

// gatedType reports whether a resource type takes only_if: every step type
// but the network devices', whose lines one commit per device applies.
func gatedType(name string) bool {
	if _, ok := resourceTypes[name]; !ok || name == "conn3x_test_container" {
		return false
	}
	for _, prefix := range []string{eosTypePrefix, junosTypePrefix, vyosTypePrefix, iosTypePrefix} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return true
}

// withOnlyIf adds only_if and skipped to a resource type's schema, on a
// copy, since a schema function may hand out a shared block.
func withOnlyIf(s providers.Schema) providers.Schema {
	b := *s.Block
	b.Attributes = maps.Clone(s.Block.Attributes)
	b.Attributes["only_if"] = &configschema.Attribute{
		Type: cty.Bool, Optional: true, WriteOnly: true,
		Description: "Run the step only when this is true. Unlike when, it may depend on what only the apply knows, such as a probe that reads the host after earlier steps. While it is false the step does nothing on the host. Not kept in state.",
	}
	b.Attributes["skipped"] = &configschema.Attribute{
		Type: cty.Bool, Computed: true,
		Description: "true while only_if kept the step from running, so it manages nothing on the host; null otherwise.",
	}
	s.Block = &b
	return s
}

// hasGate reports whether v has the type with only_if and skipped, as
// everything OpenTofu sends does. A test that calls the provider with a
// type's own shape gets the type's own behaviour.
func hasGate(v cty.Value) bool {
	ty := v.Type()
	return ty.IsObjectType() && ty.HasAttribute("skipped") && ty.HasAttribute("only_if")
}

// stripGate removes only_if and skipped from a known object.
func stripGate(v cty.Value) cty.Value {
	if !hasGate(v) {
		return v
	}
	attrs := maps.Clone(v.Type().AttributeTypes())
	delete(attrs, "only_if")
	delete(attrs, "skipped")
	if v.IsNull() || !v.IsKnown() {
		if v.IsNull() {
			return cty.NullVal(cty.Object(attrs))
		}
		return cty.UnknownVal(cty.Object(attrs))
	}
	vals := v.AsValueMap()
	delete(vals, "only_if")
	delete(vals, "skipped")
	return cty.ObjectVal(vals)
}

// dressGate puts only_if (always null: it's write-only) and skipped on what
// a resource type returned, as type full.
func dressGate(v, skipped cty.Value, full cty.Type) cty.Value {
	if v.IsNull() {
		return cty.NullVal(full)
	}
	if !v.IsKnown() {
		return cty.UnknownVal(full)
	}
	vals := v.AsValueMap()
	vals["only_if"] = cty.NullVal(cty.Bool)
	vals["skipped"] = skipped
	return cty.ObjectVal(vals)
}

// wasSkipped reports whether state holds a skipped step, which owns nothing.
func wasSkipped(state cty.Value) bool {
	if !hasGate(state) || state.IsNull() || !state.IsKnown() {
		return false
	}
	s := state.GetAttr("skipped")
	return s.IsKnown() && !s.IsNull() && s.True()
}

// gatedSkipped is skipped for a step that runs: null, or what it was.
func gatedSkipped(prior cty.Value) cty.Value {
	if hasGate(prior) && !prior.IsNull() && prior.IsKnown() && !wasSkipped(prior) {
		return prior.GetAttr("skipped")
	}
	return cty.NullVal(cty.Bool)
}

// onlyIf is the step's only_if; null without one, or with no config.
func onlyIf(cfg cty.Value) cty.Value {
	if !hasGate(cfg) || cfg.IsNull() || !cfg.IsKnown() {
		return cty.NullVal(cty.Bool)
	}
	return cfg.GetAttr("only_if")
}

// skippedState is what a skipped step records: planned with everything
// only the host can say (the computed-only attributes) null, and rev as
// its revision. What's still unknown is null too: nothing ran to learn it.
func skippedState(block *configschema.Block, planned, rev cty.Value) cty.Value {
	vals := planned.AsValueMap()
	for name, attr := range block.Attributes {
		if attr.Computed && !attr.Optional {
			vals[name] = cty.NullVal(attr.Type)
		}
	}
	out := cty.UnknownAsNull(cty.ObjectVal(vals)).AsValueMap()
	if _, ok := block.Attributes["revision"]; ok {
		out["revision"] = rev // unknown for a step that never ran: apply marks it
	}
	return cty.ObjectVal(out)
}

// skipRevision is the revision a skipped step keeps: the one it had, or,
// for a step that never ran, unknown at plan; apply then gives it one of
// its own, marked skip:. The apply log matches handlers' triggers against
// skipped revisions, so a shared value such as "" would hold back any
// handler whose triggers held that value, as try(x.revision, "") does.
func skipRevision(prior cty.Value) cty.Value {
	if !prior.IsNull() && prior.Type().HasAttribute("revision") {
		if r := prior.GetAttr("revision"); r.IsKnown() && !r.IsNull() && r.AsString() != "" {
			return r
		}
	}
	return cty.UnknownVal(cty.String)
}

// skipMark is the revision apply gives a step skipped before it ever ran.
func skipMark(planned cty.Value) cty.Value {
	if planned.IsNull() || !planned.Type().HasAttribute("revision") || planned.GetAttr("revision").IsKnown() {
		return planned
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	vals := planned.AsValueMap()
	vals["revision"] = cty.StringVal("skip:" + hex.EncodeToString(b))
	return cty.ObjectVal(vals)
}

// mayRun is planned for a step whose only_if isn't known: what it reads
// from the host may come back, or may stay null if it's skipped. Its
// revision stays as planned: unknown if running it would change the host,
// and otherwise the one a skip would keep too.
func mayRun(block *configschema.Block, planned cty.Value) cty.Value {
	vals := planned.AsValueMap()
	for name, attr := range block.Attributes {
		if attr.Computed && !attr.Optional && name != "revision" {
			vals[name] = cty.UnknownVal(attr.Type)
		}
	}
	return cty.ObjectVal(vals)
}

func (p *Provider) planGated(ctx context.Context, rt resourceType, req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	full := withOnlyIf(rt.schema()).Block.ImpliedType()
	block := rt.schema().Block
	cond, prior := onlyIf(req.Config), req.PriorState
	skippedBefore := wasSkipped(prior)
	if req.ProposedNewState.IsNull() && skippedBefore {
		return providers.PlanResourceChangeResponse{PlannedState: req.ProposedNewState} // removing it touches nothing
	}
	base := req
	base.Config, base.PriorState, base.ProposedNewState = stripGate(req.Config), stripGate(prior), stripGate(req.ProposedNewState)
	if skippedBefore {
		// A skipped step owns nothing, so running it is a first run.
		base.PriorState = cty.NullVal(block.ImpliedType())
		base.ProposedNewState = objchange.ProposedNew(block, base.PriorState, base.Config)
		base.PriorPrivate = nil
	}
	resp := p.planStep(ctx, rt, base)
	if resp.Diagnostics.HasErrors() {
		return resp
	}
	planned := resp.PlannedState
	if planned.IsNull() {
		resp.PlannedState = cty.NullVal(full)
		return resp
	}
	inLine := !base.PriorState.IsNull() && len(resp.RequiresReplace) == 0 && planned.RawEquals(base.PriorState)
	switch {
	case cond.IsKnown() && (cond.IsNull() || cond.True()), inLine:
		resp.PlannedState = dressGate(planned, gatedSkipped(prior), full)
	case !cond.IsKnown():
		resp.PlannedState = dressGate(mayRun(block, planned), cty.UnknownVal(cty.Bool), full)
		// The apply may skip it, keeping this revision: see handlerRuns.
		p.ran.note(&p.ran.undecided, resp.PlannedState.GetAttr("revision"))
	default: // false, and running it would change something: leave the host alone
		resp.RequiresReplace = nil
		resp.PlannedState = dressGate(skippedState(block, planned, skipRevision(prior)), cty.True, full)
		// Recorded here too: a step still skipped plans no change at apply,
		// and OpenTofu then doesn't call apply for it.
		p.ran.skip(resp.PlannedState.GetAttr("revision"))
	}
	if skippedBefore {
		resp.RequiresReplace = nil
	}
	return resp
}

func (p *Provider) applyGated(ctx context.Context, rt resourceType, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	full := withOnlyIf(rt.schema()).Block.ImpliedType()
	if req.PlannedState.IsNull() && wasSkipped(req.PriorState) {
		return providers.ApplyResourceChangeResponse{NewState: req.PlannedState} // removing a skipped step touches nothing
	}
	if wasSkipped(req.PlannedState) {
		// OpenTofu plans again at apply, with only_if known, so a planned
		// skip is the final word.
		state := skipMark(req.PlannedState)
		p.ran.skip(state.GetAttr("revision"))
		return providers.ApplyResourceChangeResponse{NewState: state}
	}
	base := req
	base.Config, base.PriorState, base.PlannedState = stripGate(req.Config), stripGate(req.PriorState), stripGate(req.PlannedState)
	if wasSkipped(req.PriorState) {
		base.PriorState = cty.NullVal(rt.schema().Block.ImpliedType())
	}
	resp := p.applyStep(ctx, rt, base)
	resp.NewState = dressGate(resp.NewState, gatedSkipped(req.PriorState), full)
	return resp
}

func (p *Provider) readGated(ctx context.Context, rt resourceType, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	if wasSkipped(req.PriorState) {
		// A skipped step owns nothing on the host, so there is nothing to read.
		return providers.ReadResourceResponse{NewState: req.PriorState, Private: req.Private}
	}
	full := withOnlyIf(rt.schema()).Block.ImpliedType()
	base := req
	base.PriorState = stripGate(req.PriorState)
	resp := p.readStep(ctx, rt, base)
	if resp.NewState == cty.NilVal {
		resp.NewState = req.PriorState
		return resp
	}
	resp.NewState = dressGate(resp.NewState, gatedSkipped(req.PriorState), full)
	return resp
}

// upgradeGated upgrades state the type's own way, without skipped, which
// it doesn't know, and puts skipped back.
func upgradeGated(rt resourceType, req providers.UpgradeResourceStateRequest) providers.UpgradeResourceStateResponse {
	var raw map[string]json.RawMessage
	if len(req.RawStateJSON) == 0 || json.Unmarshal(req.RawStateJSON, &raw) != nil {
		return rt.upgrade(req)
	}
	skipped := cty.NullVal(cty.Bool)
	if s, ok := raw["skipped"]; ok {
		var b *bool
		if err := json.Unmarshal(s, &b); err == nil && b != nil {
			skipped = cty.BoolVal(*b)
		}
	}
	delete(raw, "skipped")
	delete(raw, "only_if")
	stripped, err := json.Marshal(raw)
	if err != nil {
		return rt.upgrade(req)
	}
	req.RawStateJSON = stripped
	resp := rt.upgrade(req)
	if !resp.Diagnostics.HasErrors() && resp.UpgradedState != cty.NilVal {
		resp.UpgradedState = dressGate(resp.UpgradedState, skipped, withOnlyIf(rt.schema()).Block.ImpliedType())
	}
	return resp
}

// applyLog is what one apply did: the revisions it gave steps that changed
// their host, the revisions of steps it skipped, and the actions it
// destroyed. A Provider lives for
// one walk of the graph, so this is one apply's.
type applyLog struct {
	mu        sync.Mutex
	changed   map[string]bool
	skipped   map[string]bool
	undecided map[string]bool // revisions of steps a plan didn't know only_if for
	removed   map[string]bool // actions destroyed, by actionKey
}

func (l *applyLog) skip(rev cty.Value) { l.note(&l.skipped, rev) }

// note adds a known revision to one of the log's sets.
func (l *applyLog) note(set *map[string]bool, rev cty.Value) {
	if !rev.IsKnown() || rev.IsNull() || rev.Type() != cty.String {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if *set == nil {
		*set = map[string]bool{}
	}
	(*set)[rev.AsString()] = true
}

// minted records the revision an apply gave a step that changed its host.
func (p *Provider) minted(planned, state cty.Value) {
	if planned.IsNull() || state.IsNull() || !state.IsKnown() || !planned.Type().HasAttribute("revision") || planned.GetAttr("revision").IsKnown() {
		return
	}
	rev := state.GetAttr("revision")
	if !rev.IsKnown() || rev.IsNull() {
		return
	}
	p.ran.mu.Lock()
	defer p.ran.mu.Unlock()
	if p.ran.changed == nil {
		p.ran.changed = map[string]bool{}
	}
	p.ran.changed[rev.AsString()] = true
}

// holdBack reports whether an action being created, replaced, or for a
// circuit's handler updated, in this apply mustn't act.
//
// A handler's update acts only when its triggers fired: compared with what
// it last ran for, a step it watches has a new revision, an instance was
// added, or one left whose removal deleted something. The first update
// after upgrading from whole step objects to revisions doesn't act.
//
// One that watches a step only_if skipped, and nothing that changed, is
// held back: the plan fired it because that step's revision wasn't known
// yet, and it turned out the step didn't run. handlerRuns decides an
// update, and its plan shows the answer as runs.
//
// A circuit's handler that's new is held back too unless a step it watches
// changed in this apply, so adding a handler, or a notify to one, runs
// nothing until a notifier changes, as in Ansible (#1579). A new notifier
// changes the host as it's created, so on a circuit's first apply the
// handler runs. A create can't see the plan: OpenTofu plans again at apply
// with every trigger known, so the apply's own record of what changed
// decides it. The one create of an existing handler is a replace, which
// a run that failed on its first apply (leaving it tainted), conn3x taint
// or -replace asks for: its destroy, earlier in this apply, names it, and
// it acts once.
func (p *Provider) holdBack(req providers.ApplyResourceChangeRequest) bool {
	if req.PlannedState.IsNull() || !req.PlannedState.Type().HasAttribute("triggers") {
		return false
	}
	name := handlerName(req.Config)
	triggers := req.PlannedState.GetAttr("triggers")
	if restartedFirst(req.Config).RawEquals(cty.True) {
		return true // see handlerRuns
	}
	if !req.PriorState.IsNull() {
		if name == "" {
			return false // the action records the new settings and runs nothing
		}
		// OpenTofu plans again at apply, with this apply's evidence, and
		// fails the apply if that contradicts a runs the plan knew, so a
		// plan that said false never runs.
		runs := cty.UnknownVal(cty.Bool)
		if req.PlannedState.Type().HasAttribute("runs") {
			runs = req.PlannedState.GetAttr("runs")
		}
		if !runs.IsKnown() || runs.IsNull() {
			runs = p.handlerRuns(req.PriorState, req.Config, triggers)
		}
		return !runs.RawEquals(cty.True)
	}
	if !triggers.IsWhollyKnown() {
		return false
	}
	p.ran.mu.Lock()
	defer p.ran.mu.Unlock()
	skipped := false
	changed := false
	_ = cty.Walk(triggers, func(_ cty.Path, v cty.Value) (bool, error) {
		if v.IsNull() || v.Type() != cty.String {
			return true, nil
		}
		changed = changed || p.ran.changed[v.AsString()]
		skipped = skipped || p.ran.skipped[v.AsString()]
		return true, nil
	})
	switch {
	case changed:
		return false
	case skipped:
		return true
	}
	return name != "" && !p.ran.removed[actionKey(req.TypeName, req.PlannedState, name)]
}

// handlerRuns is the runs an action's update plans, from what is known so
// far: true when its triggers fired with known values, false when nothing
// that fires changed, and unknown while the answer rests on what this
// apply does first, a notifier's new revision or a step only_if may skip.
// A create is unknown too: holdBack decides it at apply, from a replace's
// destroy that the plan can't see. An action that isn't a circuit's
// handler runs only on create. holdBack asks the same at apply, where
// every trigger is known. A reload is false where a restart of its unit
// before it in the same flush runs, and unknown until that's known (#2424).
func (p *Provider) handlerRuns(prior, cfg, triggers cty.Value) cty.Value {
	runs := p.triggersRun(prior, cfg, triggers)
	if runs.RawEquals(cty.False) {
		return runs
	}
	// A reload after a restart of its unit in the same flush doesn't run.
	switch first := restartedFirst(cfg); {
	case first.RawEquals(cty.True):
		return cty.False
	case !first.IsKnown():
		return first
	}
	return runs
}

// triggersRun is handlerRuns from the triggers alone.
func (p *Provider) triggersRun(prior, cfg, triggers cty.Value) cty.Value {
	switch {
	case prior.IsNull():
		return cty.UnknownVal(cty.Bool)
	case handlerName(cfg) == "":
		return cty.False
	case !triggers.IsWhollyKnown():
		return cty.UnknownVal(cty.Bool)
	}
	was := prior.GetAttr("triggers")
	if !p.handlerFires(was, triggers) || upgradedTriggers(was, triggers) {
		return cty.False
	}
	p.ran.mu.Lock()
	defer p.ran.mu.Unlock()
	changed, skipped, undecided := false, false, false
	_ = cty.Walk(triggers, func(_ cty.Path, v cty.Value) (bool, error) {
		if !v.IsNull() && v.Type() == cty.String {
			r := v.AsString()
			changed = changed || p.ran.changed[r]
			skipped = skipped || p.ran.skipped[r]
			undecided = undecided || p.ran.undecided[r]
		}
		return true, nil
	})
	switch {
	case changed:
		return cty.True
	case skipped:
		// The plan fired it for a step that turned out not to run.
		return cty.False
	case undecided:
		return cty.UnknownVal(cty.Bool)
	}
	return cty.True
}

// planRuns puts in an action's plan whether applying it runs the action,
// as handlerRuns says (#1581). A plan that changes nothing else keeps the
// runs state holds, so it plans no change; clearRuns sets that to
// false, so a run shows as false -> true. A change that runs nothing keeps
// the revision as well: it changes nothing on the host.
func (p *Provider) planRuns(prior, cfg, planned cty.Value) cty.Value {
	if planned.IsNull() || !planned.IsKnown() || !planned.Type().HasAttribute("runs") {
		return planned
	}
	vals := planned.AsValueMap()
	if !prior.IsNull() {
		// Revision too: planRevision counts a runs that differs as a change.
		same := planned.AsValueMap()
		same["runs"], same["revision"] = prior.GetAttr("runs"), prior.GetAttr("revision")
		if cty.ObjectVal(same).RawEquals(prior) {
			return prior
		}
	}
	vals["runs"] = p.handlerRuns(prior, cfg, vals["triggers"])
	if !prior.IsNull() && vals["runs"].RawEquals(cty.False) {
		vals["revision"] = prior.GetAttr("revision")
	}
	return cty.ObjectVal(vals)
}

// settleRuns records, for an action the plan didn't know would run,
// whether it ran.
func settleRuns(state cty.Value, ran bool) cty.Value {
	if state.IsNull() || !state.IsKnown() || !state.Type().HasAttribute("runs") || state.GetAttr("runs").IsKnown() {
		return state
	}
	vals := state.AsValueMap()
	vals["runs"] = cty.BoolVal(ran)
	return cty.ObjectVal(vals)
}

// handlerFires reports whether a handler's update acts, from the triggers
// it last ran for and its triggers now, keyed by notifier (see
// notifyTriggers in internal/configs). A notifier in both fires as
// triggersFire says: a new revision, or an instance added, or one
// removed whose removal deleted something. A notifier that's new, by a
// notify added or from a flush above it whose when stopped holding,
// fires only if this apply changed the host for it: its revision is one
// this apply gave it, as a new handler's is (#1579). A notifier that left,
// to a flush or with its notify, fires only if one of its instances
// deletes on removal. Triggers from before they were keyed, a tuple, fire
// only for a step this apply changed, so upgrading runs nothing.
func (p *Provider) handlerFires(prior, now cty.Value) bool {
	keyed := func(v cty.Value) bool { return !v.IsNull() && v.Type().IsObjectType() }
	if !keyed(now) {
		return triggersFire(prior, now)
	}
	if !keyed(prior) {
		return p.changedIn(now)
	}
	was, is := prior.AsValueMap(), now.AsValueMap()
	for k, v := range is {
		pv, ok := was[k]
		switch {
		case !ok || pv.IsNull():
			if p.changedIn(v) {
				return true
			}
		case v.IsNull():
			// a flush with when ran it for this notifier
		case triggersFire(pv, v):
			return true
		}
	}
	for k, pv := range was {
		if _, ok := is[k]; !ok && deletesOnRemoval(pv) {
			return true
		}
	}
	return false
}

// changedIn reports whether v holds a revision this apply gave a step
// that changed its host.
func (p *Provider) changedIn(v cty.Value) bool {
	p.ran.mu.Lock()
	defer p.ran.mu.Unlock()
	changed := false
	_ = cty.Walk(v, func(_ cty.Path, e cty.Value) (bool, error) {
		if !e.IsNull() && e.IsKnown() && e.Type() == cty.String {
			changed = changed || p.ran.changed[e.AsString()]
		}
		return true, nil
	})
	return changed
}

// deletesOnRemoval reports whether a notifier's recorded instances hold one
// whose removal deletes something.
func deletesOnRemoval(v cty.Value) bool {
	if v.IsNull() || !v.IsKnown() {
		return false
	}
	if _, inst := instanceRevision(v); inst {
		return v.GetAttr("on_remove").RawEquals(cty.StringVal(onRemoveDelete))
	}
	if ty := v.Type(); ty.IsObjectType() || ty.IsMapType() {
		for it := v.ElementIterator(); it.Next(); {
			if _, e := it.Element(); deletesOnRemoval(e) {
				return true
			}
		}
	}
	return false
}

// handlerName is the handler an action's config says it lowered to, or ""
// for an action that isn't a circuit's handler.
func handlerName(cfg cty.Value) string {
	if cfg == cty.NilVal || cfg.IsNull() || !cfg.IsKnown() || !cfg.Type().IsObjectType() || !cfg.Type().HasAttribute("handler") {
		return ""
	}
	h := cfg.GetAttr("handler")
	if !h.IsKnown() || h.IsNull() || h.Type() != cty.String {
		return ""
	}
	return h.AsString()
}

// handlerPrivate is the private data an action's plan carries: its
// handler's name. A replace's destroy gets the plan's private data but no
// config, so this is how it names the handler it destroys; a removal's
// plan has no config, so it names none.
func handlerPrivate(cfg cty.Value) []byte {
	if name := handlerName(cfg); name != "" {
		return []byte(name)
	}
	return nil
}

// actionKey names a handler on a host, so a replace matches only its own
// destroy. Two handlers share a key only if they have the same circuit and
// name on the same host, in different modules.
func actionKey(typeName string, v cty.Value, name string) string {
	key := typeName + " " + name
	if conn := priorSSH(v); !conn.IsNull() {
		key += " " + hostPort(conn)
	}
	return key
}

// remove records a handler destroyed in this apply, as a replace does
// before it creates the new one. name is from the plan's private data:
// empty for a handler being removed, which nothing then matches.
func (l *applyLog) remove(typeName string, prior cty.Value, name string) {
	if prior.IsNull() || !prior.IsKnown() || name == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.removed == nil {
		l.removed = map[string]bool{}
	}
	l.removed[actionKey(typeName, prior, name)] = true
}
