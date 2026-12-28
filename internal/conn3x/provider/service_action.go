// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/service"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

// conn3x_service_action restarts, reloads, starts or stops a unit whenever
// its triggers change. Circuit handlers lower to it, with the notifying
// steps as triggers, so the action runs only when one of them changed.

func serviceActionSchema() providers.Schema {
	return providers.Schema{
		Block: &configschema.Block{
			Description: "Restarts, reloads, starts or stops a systemd unit when its triggers change.",
			Attributes: map[string]*configschema.Attribute{
				"id":           {Type: cty.String, Computed: true},
				"revision":     revisionAttr(),
				"name":         {Type: cty.String, Optional: true, Description: "Unit name. Required, except with action = \"daemon-reload\", which takes none."},
				"action":       {Type: cty.String, Optional: true, Computed: true, Description: "\"restart\" (default), \"start\", \"stop\", \"reload\", \"try-restart\", \"try-reload\" or \"daemon-reload\". start runs a oneshot unit, even one RemainAfterExit keeps active, and waits for it to finish; stop leaves a unit that isn't installed alone. A reload of a unit that isn't running starts it; the try- actions leave a stopped unit stopped."},
				"triggers":     {Type: cty.DynamicPseudoType, Optional: true, Description: "Any value; the action runs again whenever it changes."},
				"serial":       {Type: cty.Bool, Optional: true, Description: "Act on one host at a time, waiting for systemctl to return before the next."},
				"reset_failed": {Type: cty.Bool, Optional: true, Description: "With action = \"restart\" or \"start\": clear the unit's failed state and start limit first, so a unit that systemd refuses with \"start request repeated too quickly\" starts."},
				"handler":      handlerAttr(),
				"runs":         runsAttr(),
				"restarts": {
					Type: cty.DynamicPseudoType, Optional: true, WriteOnly: true,
					Description: "Set by the circuit on a reload handler, so leave it unset: the restarts that run before it in the same flush, on this host. Where one restarts the same unit, the reload doesn't run, since the restart loaded everything.",
				},
			},
			BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
		},
	}
}

func validateServiceAction(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() {
		return diags
	}
	a, n := cfg.GetAttr("action"), cfg.GetAttr("name")
	if known(a) && !slices.Contains(serviceActions, a.AsString()) {
		diags = diags.Append(attrError("action", fmt.Sprintf("action must be one of %s, not %q", strings.Join(serviceActions, ", "), a.AsString())))
	}
	daemonReload := known(a) && a.AsString() == "daemon-reload"
	switch {
	case daemonReload && !n.IsNull():
		diags = diags.Append(attrError("name", "daemon-reload acts on systemd itself, not a unit, so it takes no name"))
	case !daemonReload && a.IsKnown() && n.IsNull():
		diags = diags.Append(attrError("name", "name is required, except with action = \"daemon-reload\""))
	}
	// A failed unit isn't running, so only a restart or a start would act on
	// what reset_failed clears.
	if rf := cfg.GetAttr("reset_failed"); known(rf) && rf.True() && known(a) && a.AsString() != "restart" && a.AsString() != "start" {
		diags = diags.Append(attrError("reset_failed", fmt.Sprintf("reset_failed works with action = \"restart\" or \"start\", not %q", a.AsString())))
	}
	// Only a handler the circuit lowered has handler set. Unknown, either
	// one waits for the plan.
	if r, h := cfg.GetAttr("restarts"), cfg.GetAttr("handler"); r.IsKnown() && !r.IsNull() && h.IsKnown() && h.IsNull() {
		diags = diags.Append(attrError("restarts", "restarts is set by the circuit on a reload handler, so leave it unset"))
	}
	if known(n) {
		if err := (service.Desired{Name: n.AsString()}).Validate(); err != nil {
			diags = diags.Append(attrError("name", err.Error()))
		}
	}
	return diags
}

func planServiceAction(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	var resp providers.PlanResourceChangeResponse
	if req.ProposedNewState.IsNull() {
		resp.PlannedState = req.ProposedNewState
		return resp
	}
	vals := req.ProposedNewState.AsValueMap()
	if vals["action"].IsNull() {
		vals["action"] = cty.StringVal("restart")
	}
	vals["handler"] = cty.NullVal(cty.String) // write-only
	vals["restarts"] = cty.NullVal(cty.DynamicPseudoType)
	resp.PlannedPrivate = handlerPrivate(req.Config)
	if name := vals["name"]; name.IsNull() {
		vals["id"] = planID(req, "service-action", "daemon-reload")
	} else if name.IsKnown() {
		vals["id"] = planID(req, "service-action", service.Unit(name.AsString()))
	} else {
		vals["id"] = cty.UnknownVal(cty.String)
	}
	resp.PlannedState = cty.ObjectVal(vals)
	resp.RequiresReplace = replaceOnTriggers(req.Config, req.PriorState, vals["triggers"])
	return resp
}

// replaceOnTriggers is what a service_action step's plan replaces it for,
// so that it runs again: its triggers, when they fired. Nothing else does.
// A circuit's handler is never replaced for them. It plans an update, which
// runs it when they fired (see holdBack), so state keeps the triggers it
// last ran for until a run succeeds: a run that fails, or that an earlier
// handler's failure kept from happening, fires again on the next plan.
func replaceOnTriggers(cfg, prior, now cty.Value) []cty.Path {
	if prior.IsNull() || handlerName(cfg) != "" {
		return nil
	}
	if was := prior.GetAttr("triggers"); !now.IsWhollyKnown() || (triggersFire(was, now) && !upgradedTriggers(was, now)) {
		return []cty.Path{cty.GetAttrPath("triggers")}
	}
	return nil
}

// handlerAttr names the circuit's handler an action lowered to, as
// CIRCUIT__NAME. It's write-only, so state never holds it and an upgrade
// shows no change; the plan carries it in private data instead, which is
// all a replace's destroy gets (see holdBack).
func handlerAttr() *configschema.Attribute {
	return &configschema.Attribute{
		Type: cty.String, Optional: true, WriteOnly: true,
		Description: "Set by the circuit to the handler's name, so leave it unset. When the handler is first created, it runs only if a step it watches changed the host in the same apply.",
	}
}

// runsAttr is what the plan says about running the action (see planRuns).
func runsAttr() *configschema.Attribute {
	return &configschema.Attribute{
		Type: cty.Bool, Computed: true,
		Description: "Whether applying the plan runs the action: true, false, or unknown until the steps it watches have applied. After an apply, whether that apply ran it.",
	}
}

// actionRuns reports whether an apply runs the action: a create, which for
// a service_action step a change of triggers forces too, or a handler's
// update, which applyStep sends only when its triggers fired. Any other
// update only records the new settings.
func actionRuns(req providers.ApplyResourceChangeRequest) bool {
	return !req.PlannedState.IsNull() && (req.PriorState.IsNull() || handlerName(req.Config) != "")
}

// restartedFirst reports whether a restart before this reload, in the same
// flush, restarts its unit on this host (see supersedeReload in
// internal/configs): true, false, or unknown until that restart's runs is.
func restartedFirst(cfg cty.Value) cty.Value {
	if cfg == cty.NilVal || cfg.IsNull() || !cfg.IsKnown() || !cfg.Type().IsObjectType() || !cfg.Type().HasAttribute("restarts") {
		return cty.False
	}
	name := cfg.GetAttr("name")
	found, unknown := false, false
	_ = cty.Walk(cfg.GetAttr("restarts"), func(_ cty.Path, v cty.Value) (bool, error) {
		if !v.IsKnown() {
			unknown = true
			return false, nil
		}
		ty := v.Type()
		if v.IsNull() || !ty.IsObjectType() || !ty.HasAttribute("name") || !ty.HasAttribute("runs") {
			return true, nil
		}
		n, runs := v.GetAttr("name"), v.GetAttr("runs")
		if runs.Type() != cty.Bool || n.Type() != cty.String || name.Type() != cty.String {
			return false, nil // not what a circuit sets, which validate refuses
		}
		switch {
		case runs.IsKnown() && (runs.IsNull() || runs.False()):
		case !runs.IsKnown() || !n.IsKnown() || !name.IsKnown():
			unknown = true
		case !n.IsNull() && !name.IsNull() && service.Unit(n.AsString()) == service.Unit(name.AsString()):
			found = true
		}
		return false, nil
	})
	switch {
	case found:
		return cty.True
	case unknown:
		return cty.UnknownVal(cty.Bool)
	}
	return cty.False
}

// readServiceAction keeps state as it is, since an action has nothing on
// the host to drift. Not even runs: clearRuns resets that before the
// refresh, so a refresh-only plan finds no drift (#1602).
func readServiceAction(_ context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	return providers.ReadResourceResponse{NewState: req.PriorState}
}

// clearRuns sets an action's runs from state to false as OpenTofu reads
// the state for a plan, so the next plan shows a run as false -> true
// rather than hiding one that runs again. State keeps the true an apply
// that ran it stored, as the plan said it would. Doing it in the upgrade,
// not the refresh, puts false in the plan's previous-run state as well,
// so it isn't a change outside Conn3x (#1602), and a -refresh=false plan
// sees it too. A step only_if skipped gets null instead, as skippedState
// plans it, or every plan shows false -> null (#1702).
func clearRuns(state cty.Value) cty.Value {
	if state == cty.NilVal || state.IsNull() || !state.IsKnown() || !state.Type().HasAttribute("runs") {
		return state
	}
	runs := cty.False
	if wasSkipped(state) {
		runs = cty.NullVal(cty.Bool)
	}
	if state.GetAttr("runs").RawEquals(runs) {
		return state
	}
	vals := state.AsValueMap()
	vals["runs"] = runs
	return cty.ObjectVal(vals)
}

func applyServiceAction(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	var resp providers.ApplyResourceChangeResponse
	resp.NewState = req.PlannedState
	if !actionRuns(req) {
		return resp
	}
	host, err := dialForApply(ctx, req.PlannedState.GetAttr("ssh"))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
		return resp
	}
	action := req.PlannedState.GetAttr("action").AsString()
	if action == "daemon-reload" {
		if err := service.DaemonReload(ctx, host); err != nil {
			resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("systemctl daemon-reload: %w", err))
		}
		return resp
	}
	name := req.PlannedState.GetAttr("name").AsString()
	if s := req.PlannedState.GetAttr("serial"); !s.IsNull() && s.True() {
		mu := serialLock(name)
		mu.Lock()
		defer mu.Unlock()
	}
	if rf := req.PlannedState.GetAttr("reset_failed"); !rf.IsNull() && rf.True() {
		if err := service.ResetFailed(ctx, host, name); err != nil {
			resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("service %s: %w", service.Unit(name), err))
			return resp
		}
	}
	switch action {
	case "start":
		err = service.Start(ctx, host, name)
	case "stop":
		err = service.Stop(ctx, host, name)
	case "reload":
		err = service.Reload(ctx, host, name)
	case "try-restart":
		err = service.TryRestart(ctx, host, name)
	case "try-reload":
		err = service.TryReload(ctx, host, name)
	default:
		err = service.Restart(ctx, host, name)
	}
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("service %s: %w", service.Unit(name), err))
	}
	return resp
}

// serviceActions are the actions a service_action step takes.
var serviceActions = []string{"restart", "start", "stop", "reload", "try-restart", "try-reload", "daemon-reload"}

var serialLocks sync.Map // unit name => *sync.Mutex

// serialLock returns the lock that serial actions on unit take, one per
// unit across every host and circuit in this apply.
func serialLock(unit string) *sync.Mutex {
	mu, _ := serialLocks.LoadOrStore(service.Unit(unit), &sync.Mutex{})
	return mu.(*sync.Mutex)
}

// triggersFire reports whether a handler's triggers changed in a way that
// means its steps changed the host. A looping or when-filtered step's
// instances record their revision and on_remove (see hostInstances in
// internal/configs): an added instance or a new revision fires, and a
// removed one fires only if its removal deleted something. An instance
// recorded as a bare revision, before on_remove was, fires as it always did.
func triggersFire(prior, now cty.Value) bool {
	if prior.IsNull() || now.IsNull() {
		return !prior.RawEquals(now)
	}
	pr, pInst := instanceRevision(prior)
	nr, nInst := instanceRevision(now)
	if pInst || nInst {
		return !pr.RawEquals(nr) // on_remove alone changes nothing on the host
	}
	pt, nt := prior.Type(), now.Type()
	switch {
	case pt.IsTupleType() && nt.IsTupleType() && prior.LengthInt() == now.LengthInt():
		for i := 0; i < now.LengthInt(); i++ {
			if triggersFire(prior.Index(cty.NumberIntVal(int64(i))), now.Index(cty.NumberIntVal(int64(i)))) {
				return true
			}
		}
		return false
	case pt.IsObjectType() && nt.IsObjectType():
		was, is := prior.AsValueMap(), now.AsValueMap()
		for k, v := range is {
			if p, ok := was[k]; !ok || triggersFire(p, v) {
				return true
			}
		}
		for k, p := range was {
			if _, ok := is[k]; !ok {
				if _, inst := instanceRevision(p); !inst || p.GetAttr("on_remove").RawEquals(cty.StringVal(onRemoveDelete)) {
					return true
				}
			}
		}
		return false
	}
	return !prior.RawEquals(now)
}

// instanceRevision returns the revision of an instance a handler watches
// with its on_remove, and the value itself for anything else.
func instanceRevision(v cty.Value) (cty.Value, bool) {
	ty := v.Type()
	if v.IsNull() || !ty.IsObjectType() || len(ty.AttributeTypes()) != 2 || !ty.HasAttribute("revision") || !ty.HasAttribute("on_remove") {
		return v, false
	}
	return v.GetAttr("revision"), true
}

// upgradedTriggers reports the first plan after upgrading: handlers used to
// watch whole step objects and now watch their revisions, which state from
// before doesn't have yet. Old objects against nothing but null revisions
// mean nothing changed on the host.
func upgradedTriggers(prior, now cty.Value) bool {
	return hasObjects(prior) && onlyNulls(now)
}

// hasObjects reports whether triggers hold whole step objects, which always
// have an id, as handlers recorded before revisions existed.
func hasObjects(v cty.Value) bool {
	if v.IsNull() || !v.IsKnown() {
		return false
	}
	ty := v.Type()
	if ty.IsObjectType() && ty.HasAttribute("id") {
		return true
	}
	if ty.IsTupleType() || ty.IsListType() || ty.IsObjectType() || ty.IsMapType() {
		for it := v.ElementIterator(); it.Next(); {
			if _, e := it.Element(); hasObjects(e) {
				return true
			}
		}
	}
	return false
}

func onlyNulls(v cty.Value) bool {
	if v.IsNull() {
		return true
	}
	if r, ok := instanceRevision(v); ok {
		return r.IsNull()
	}
	ty := v.Type()
	if !ty.IsTupleType() && !ty.IsListType() && !ty.IsObjectType() && !ty.IsMapType() {
		return false
	}
	for it := v.ElementIterator(); it.Next(); {
		if _, e := it.Element(); !onlyNulls(e) {
			return false
		}
	}
	return true
}
