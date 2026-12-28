// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package configs

import (
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// A flush runs, where it's written, each handler a step above it notified
// since the flush before, as Ansible's meta: flush_handlers does:
//
//	step "repo" {
//	  apt_repository { ... }
//	  notify = [handler.apt_update]
//	}
//
//	flush "repo_ready" {}
//
//	step "docker" { ... }
//
// The handlers run there in the order written, each once, and the steps
// below wait for them. A step below that notifies a handler again runs it
// again, at the next flush or at the end of the circuit. A flush's when
// picks hosts as a step's does; where it's false, the handlers notified
// above it wait for the next flush or the end, as Ansible keeps their
// notifications.
//
// Each run is a resource of its own, CIRCUIT__HANDLER__FLUSH, whose
// handler name is CIRCUIT__HANDLER@FLUSH, so it's updated in place, keeps
// the triggers it last ran for until a run succeeds, and is held back on
// create, as the handler's run at the end is.

// pendingNotify is a step that notified a handler the handler hasn't run
// for yet.
type pendingNotify struct {
	step *Resource
	// skip are the whens of flushes that passed it over: where one is
	// true, that flush ran the handler for it.
	skip []hclsyntax.Expression
}

// probeRead is a reference, in a handler a flush ran or in the flush's
// when, to a probe not declared yet. A probe below a flush waits for the
// flush's handler actions, so such a read is a cycle (#2104).
type probeRead struct {
	flush, handler string // handler is "" for the flush's when
	rng            hcl.Range
}

// noteProbeReads adds to reads each probe of the circuit that node
// references, once per probe, keyed by probe name.
func noteProbeReads(circuit string, node hclsyntax.Node, flush, handler string, reads map[string][]probeRead) {
	seen := map[string]bool{}
	_ = hclsyntax.VisitAll(node, func(n hclsyntax.Node) hcl.Diagnostics {
		e, ok := n.(*hclsyntax.ScopeTraversalExpr)
		if !ok || len(e.Traversal) < 3 || e.Traversal.RootName() != "data" {
			return nil
		}
		typ, ok1 := e.Traversal[1].(hcl.TraverseAttr)
		name, ok2 := e.Traversal[2].(hcl.TraverseAttr)
		probe, isProbe := strings.CutPrefix(name.Name, circuit+"__")
		if !ok1 || !ok2 || typ.Name != "conn3x_command" || !isProbe || seen[probe] {
			return nil
		}
		seen[probe] = true
		reads[probe] = append(reads[probe], probeRead{flush: flush, handler: handler, rng: e.SrcRange})
		return nil
	})
}

// probeBelowFlush reports the reads of probe pName made above it.
func probeBelowFlush(pName string, reads []probeRead) hcl.Diagnostics {
	var diags hcl.Diagnostics
	for _, r := range reads {
		d := &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "Handler reads a probe below its flush",
			Detail:   fmt.Sprintf("Handler %q runs at flush %q and reads probe %q, which is declared below that flush and waits for it. Move the probe above the flush, or read it in a step after the flush.", r.handler, r.flush, pName),
			Subject:  r.rng.Ptr(),
		}
		if r.handler == "" {
			d.Summary = "Flush reads a probe below it"
			d.Detail = fmt.Sprintf("The when of flush %q reads probe %q, which is declared below that flush and waits for it. Move the probe above the flush.", r.flush, pName)
		}
		diags = append(diags, d)
	}
	return diags
}

var flushSchema = &hcl.BodySchema{Attributes: []hcl.AttributeSchema{{Name: "when"}}}

// notifyTriggers is what a handler's run watches: the revisions of the
// steps that notified it on this host, with removals as hostRevisions
// gives them, keyed by each step's address. Keyed, a notifier that moves
// to a flush, or a notify that's added or taken away, changes one key and
// leaves the rest as they were, so the provider can tell it from a step
// that changed. A step a flush with when passed over counts only on the
// hosts where no such when held, and is null where one did.
func notifyTriggers(pending []pendingNotify, rng hcl.Range) *hclsyntax.ObjectConsExpr {
	out := &hclsyntax.ObjectConsExpr{SrcRange: rng, OpenRange: rng}
	seen := map[string]bool{}
	for _, p := range pending {
		addr := p.step.Type + "." + p.step.Name
		if seen[addr] {
			continue // notify named the handler twice
		}
		seen[addr] = true
		val := hostRevisions([]*Resource{p.step}, rng, true).Exprs[0]
		if len(p.skip) > 0 {
			cond := p.skip[0]
			for _, s := range p.skip[1:] {
				cond = &hclsyntax.BinaryOpExpr{LHS: cond, Op: hclsyntax.OpLogicalOr, RHS: s, SrcRange: rng}
			}
			val = &hclsyntax.ConditionalExpr{
				Condition:   cond,
				TrueResult:  &hclsyntax.LiteralValueExpr{Val: cty.NullVal(cty.DynamicPseudoType), SrcRange: rng},
				FalseResult: val,
				SrcRange:    rng,
			}
		}
		out.Items = append(out.Items, hclsyntax.ObjectConsItem{
			KeyExpr:   &hclsyntax.LiteralValueExpr{Val: cty.StringVal(addr), SrcRange: rng},
			ValueExpr: val,
		})
	}
	return out
}

// lowerFlush lowers a flush: a run of each handler with notifiers pending,
// in the order the handlers are written, each waiting for the one before
// and the steps above. It returns those runs and what the step after the
// flush waits for. It clears pending, or with when marks it passed over,
// and notes in reads the probes its handlers and when reference.
func lowerFlush(circuit string, flush *hcl.Block, seen map[string]hcl.Range, handlers hcl.Blocks, pending map[string][]pendingNotify, reported map[string]bool, reads map[string][]probeRead, hosts hcl.Expression, sshAttrs hclsyntax.Attributes, sshRange hcl.Range, chain []*Resource, perHost bool) ([]*Resource, []*Resource, hcl.Diagnostics) {
	var diags hcl.Diagnostics
	fName := flush.Labels[0]
	if !validCircuitName(fName) {
		return nil, chain, append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "Invalid flush name",
			Detail:   "A flush name must be a valid identifier without a double underscore.",
			Subject:  &flush.LabelRanges[0],
		})
	}
	if prev, dup := seen[fName]; dup {
		return nil, chain, append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "Duplicate flush",
			Detail:   fmt.Sprintf("Circuit %q already has a flush named %q, declared at %s.", circuit, fName, prev),
			Subject:  &flush.DefRange,
		})
	}
	seen[fName] = flush.DefRange
	body, ok := flush.Body.(*hclsyntax.Body)
	if !ok {
		return nil, chain, append(diags, nativeSyntaxRequired(flush.DefRange))
	}
	if _, cDiags := flush.Body.Content(flushSchema); cDiags.HasErrors() {
		return nil, chain, append(diags, cDiags...)
	}
	when := body.Attributes["when"]
	forEach := hosts
	if when != nil {
		if whenDiags := loopRefs(hclsyntax.Attributes{"when": when}, nil, false); whenDiags.HasErrors() {
			return nil, chain, append(diags, whenDiags...)
		}
		forEach = &whenFilter{instances: hosts, cond: when.Expr}
	}

	var runs, restarts []*Resource
	next := chain
	ran := map[string]bool{}
	for _, h := range handlers {
		hName := h.Labels[0]
		// A bad or repeated handler is reported where the handlers lower.
		if !validCircuitName(hName) || ran[hName] || len(pending[hName]) == 0 {
			continue
		}
		ran[hName] = true
		r, hDiags := lowerHandler(circuit, h, forEach, sshAttrs, sshRange, pending[hName], fName, next, perHost)
		if !reported[hName] {
			diags = append(diags, hDiags...)
			reported[hName] = len(hDiags) > 0
		}
		if r == nil {
			continue
		}
		if hb, ok := h.Body.(*hclsyntax.Body); ok && !hDiags.HasErrors() {
			noteProbeReads(circuit, hb, fName, hName, reads)
		}
		restarts = supersedeReload(h, r, restarts, chainRange(h, perHost))
		runs = append(runs, r)
		next = chainAfter(next, r, perHost)
	}
	if when != nil && len(runs) > 0 { // with no runs, when lowers into nothing
		noteProbeReads(circuit, when.Expr, fName, "", reads)
	}
	for hName, ps := range pending {
		if when == nil {
			delete(pending, hName)
			continue
		}
		for i := range ps {
			ps[i].skip = append(slices.Clip(ps[i].skip), when.Expr)
		}
	}
	return runs, next, diags
}

// A restart reloads everything a reload would, so a reload of a unit that
// a handler before it in the same run, a flush or the end, restarted on
// the host doesn't run: before handlers ran in order, systemd merged the
// two jobs. Run right after systemctl restart returns, a reload's SIGHUP
// can reach a Type=simple service before it handles the signal, and kill
// it (#2424). A reload written before the restart still runs: it can't
// know yet whether the restart will, without waiting for it, and its
// SIGHUP reaches a process that was already running.

// serviceAction is the action a service handler takes, or "" for a
// command handler or an action that isn't a literal.
func serviceAction(h *hcl.Block) string {
	body, ok := h.Body.(*hclsyntax.Body)
	if !ok {
		return ""
	}
	for _, b := range body.Blocks {
		if b.Type != "service" {
			continue
		}
		a, ok := b.Body.Attributes["action"]
		if !ok {
			return "restart"
		}
		v, diags := a.Expr.Value(nil)
		if diags.HasErrors() || !v.IsKnown() || v.IsNull() || v.Type() != cty.String {
			return ""
		}
		return v.AsString()
	}
	return ""
}

// supersedeReload gives r, the run of handler h, the restarts before it in
// the same run as restarts: what each one's run is on this host, its
// unit's name and whether it runs. The provider holds a reload back where
// one restarts the same unit. It returns the restarts for the handler
// after it.
//
//	restarts = [{ for k, v in RESTART : k => { name = v.name, runs = v.runs } if k == each.key }, ...]
func supersedeReload(h *hcl.Block, r *Resource, restarts []*Resource, rng hcl.Range) []*Resource {
	switch serviceAction(h) {
	case "restart":
		return append(restarts, r)
	case "reload", "try-reload":
	default:
		return restarts
	}
	if len(restarts) == 0 {
		return restarts
	}
	v := func(attr string) hclsyntax.Expression {
		return &hclsyntax.ScopeTraversalExpr{Traversal: hcl.Traversal{hcl.TraverseRoot{Name: "v", SrcRange: rng}, hcl.TraverseAttr{Name: attr, SrcRange: rng}}, SrcRange: rng}
	}
	lit := func(s string) hclsyntax.Expression {
		return &hclsyntax.LiteralValueExpr{Val: cty.StringVal(s), SrcRange: rng}
	}
	list := &hclsyntax.TupleConsExpr{SrcRange: rng, OpenRange: rng}
	for _, rs := range restarts {
		e := hostInstance(&hclsyntax.ScopeTraversalExpr{
			Traversal: hcl.Traversal{hcl.TraverseRoot{Name: rs.Type, SrcRange: rng}, hcl.TraverseAttr{Name: rs.Name, SrcRange: rng}},
			SrcRange:  rng,
		}, rng, false).(*hclsyntax.ForExpr)
		e.ValExpr = &hclsyntax.ObjectConsExpr{Items: []hclsyntax.ObjectConsItem{
			{KeyExpr: lit("name"), ValueExpr: v("name")},
			{KeyExpr: lit("runs"), ValueExpr: v("runs")},
		}, SrcRange: rng, OpenRange: rng}
		list.Exprs = append(list.Exprs, e)
	}
	r.Config.(*hclsyntax.Body).Attributes["restarts"] = &hclsyntax.Attribute{Name: "restarts", Expr: list, SrcRange: rng, NameRange: rng}
	return restarts
}
