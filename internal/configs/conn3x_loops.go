// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package configs

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// A step with for_each repeats over items on every host. It lowers to one
// resource instance per host and item, keyed "<host>/<item key>", whose
// each.value is an object:
//
//	{ host_key = <host name>, host = <hosts entry>, item_key = <key>, item = <value> }
//
// Inside the step, each.key and each.value still mean the host, and
// item.key and item.value mean the item; rewriteLoopRefs maps them onto
// that object.

// hostItemProduct is a looping step's for_each.
type hostItemProduct struct {
	hosts, items hcl.Expression
	// lenient leaves a host's items that aren't known yet unknown, rather
	// than an error, for an import block, as whenFilter's does.
	lenient bool
}

var _ hcl.Expression = (*hostItemProduct)(nil)

func (p *hostItemProduct) Value(ctx *hcl.EvalContext) (cty.Value, hcl.Diagnostics) {
	hosts, diags := p.hosts.Value(ctx)
	if diags.HasErrors() {
		return cty.DynamicVal, diags
	}
	// Marks (ephemeral, sensitive) ride on the result, where the for_each
	// checks report them; iterating a marked value would panic.
	hosts, hostMarks := hosts.Unmark()
	marks := []cty.ValueMarks{hostMarks}
	if !hosts.IsKnown() {
		return cty.DynamicVal.WithMarks(marks...), diags
	}
	// Items that name each are read once for each host, with each.key and
	// each.value that host's, so they can differ by host; the rest are the
	// same for every host and read once.
	perHost := p.perHost()
	var shared []itemPair
	if !perHost {
		items, itemDiags := p.items.Value(ctx)
		diags = append(diags, itemDiags...)
		if diags.HasErrors() {
			return cty.DynamicVal, diags
		}
		var known bool
		var d hcl.Diagnostics
		if shared, known, d = p.pairs(items, &marks); d.HasErrors() || !known {
			return cty.DynamicVal.WithMarks(marks...), append(diags, d...)
		}
	}
	out := map[string]cty.Value{}
	for it := hosts.ElementIterator(); it.Next(); {
		hk, hv := it.Element()
		pairs := shared
		if perHost {
			child := ctx.NewChild()
			child.Variables = map[string]cty.Value{"each": cty.ObjectVal(map[string]cty.Value{"key": hk, "value": hv})}
			items, itemDiags := p.items.Value(child)
			diags = append(diags, onHost(itemDiags, hk.AsString())...)
			if itemDiags.HasErrors() {
				return cty.DynamicVal, diags
			}
			var known bool
			var d hcl.Diagnostics
			pairs, known, d = p.pairs(items, &marks)
			if d.HasErrors() {
				return cty.DynamicVal, append(diags, onHost(d, hk.AsString())...)
			}
			if !known && p.lenient {
				return cty.DynamicVal.WithMarks(marks...), diags
			}
			if !known {
				rng := p.items.Range()
				return cty.DynamicVal, append(diags, &hcl.Diagnostic{
					Severity: hcl.DiagError,
					Summary:  "for_each isn't known yet",
					Detail: fmt.Sprintf("for_each decides which items the step has on %s, so it has to be known when planning, but on %s it depends on something only the apply will know. "+
						"A host that doesn't exist yet has no facts: give its entry in hosts the value for_each needs, such as os = \"ubuntu\", and read that first, as in try(each.value.os, ...).", hk.AsString(), hk.AsString()),
					Subject: &rng,
				})
			}
		}
		for _, item := range pairs {
			out[hk.AsString()+"/"+item.key] = cty.ObjectVal(map[string]cty.Value{
				"host_key": hk, "host": hv, "item_key": cty.StringVal(item.key), "item": item.value,
			})
		}
	}
	if len(out) == 0 {
		return cty.EmptyObjectVal.WithMarks(marks...), diags
	}
	return cty.ObjectVal(out).WithMarks(marks...), diags
}

// onHost says which host each of diags came from, since the same items
// expression is read once per host.
func onHost(diags hcl.Diagnostics, host string) hcl.Diagnostics {
	out := make(hcl.Diagnostics, len(diags))
	for i, d := range diags {
		c := *d
		c.Detail = fmt.Sprintf("On %s: %s", host, d.Detail)
		out[i] = &c
	}
	return out
}

// perHost reports whether the items name each, and so differ by host.
func (p *hostItemProduct) perHost() bool {
	for _, t := range p.items.Variables() {
		if t.RootName() == "each" {
			return true
		}
	}
	return false
}

// pairs reads one evaluation of the items, adding their marks to marks. It
// returns false while they, or any of their keys, aren't known yet.
func (p *hostItemProduct) pairs(items cty.Value, marks *[]cty.ValueMarks) ([]itemPair, bool, hcl.Diagnostics) {
	items, itemMarks := items.Unmark()
	*marks = append(*marks, itemMarks)
	if !items.IsKnown() {
		return nil, false, nil
	}
	pairs, keyMarks, err := itemPairs(items)
	*marks = append(*marks, keyMarks)
	if err != nil {
		rng := p.items.Range()
		return nil, false, hcl.Diagnostics{{
			Severity: hcl.DiagError,
			Summary:  "Invalid for_each in step",
			Detail:   err.Error(),
			Subject:  &rng,
		}}
	}
	return pairs, pairs != nil, nil
}

type itemPair struct {
	key   string
	value cty.Value
}

// itemPairs reads for_each: a map or object by key, or a list or set of
// strings with each string as its own key. It returns nil while any key is
// still unknown. Marks on list or set strings, which become keys, are
// returned separately.
func itemPairs(items cty.Value) ([]itemPair, cty.ValueMarks, error) {
	ty := items.Type()
	if items.IsNull() {
		return nil, nil, fmt.Errorf("for_each is null; give it a map, or a list or set of strings")
	}
	pairs := []itemPair{} // empty but not nil: nil means a key is unknown
	marks := cty.ValueMarks{}
	switch {
	case ty.IsMapType() || ty.IsObjectType():
		for it := items.ElementIterator(); it.Next(); {
			k, v := it.Element()
			pairs = append(pairs, itemPair{k.AsString(), v})
		}
	case ty.IsListType() || ty.IsSetType() || ty.IsTupleType():
		seen := map[string]bool{}
		for it := items.ElementIterator(); it.Next(); {
			_, v := it.Element()
			marked := v
			v, m := v.Unmark()
			for k := range m {
				marks[k] = struct{}{}
			}
			if !v.IsKnown() {
				return nil, marks, nil
			}
			if v.IsNull() || !v.Type().Equals(cty.String) {
				return nil, nil, fmt.Errorf("a list or set in for_each must hold strings, which become the item keys; use a map for anything else")
			}
			if seen[v.AsString()] {
				return nil, nil, fmt.Errorf("for_each lists %q twice; each item needs its own key", v.AsString())
			}
			seen[v.AsString()] = true
			pairs = append(pairs, itemPair{v.AsString(), marked})
		}
	default:
		return nil, nil, fmt.Errorf("for_each must be a map, or a list or set of strings, not %s", ty.FriendlyName())
	}
	return pairs, marks, nil
}

// Variables leaves out each, which is set per host here; OpenTofu would
// refuse it in a for_each.
func (p *hostItemProduct) Variables() []hcl.Traversal {
	out := append([]hcl.Traversal{}, p.hosts.Variables()...)
	for _, t := range p.items.Variables() {
		if t.RootName() != "each" {
			out = append(out, t)
		}
	}
	return out
}

func (p *hostItemProduct) Functions() []hcl.Traversal { return exprFunctions(p.hosts, p.items) }

func (p *hostItemProduct) Range() hcl.Range      { return p.items.Range() }
func (p *hostItemProduct) StartRange() hcl.Range { return p.items.StartRange() }

// hostInstances is a handler's trigger for a looping step: the revisions of
// the step's instances on the handler's host.
//
//	{ for k, v in STEP : k => v.revision if startswith(k, "${each.key}/") }
//
// withRemoval adds what each instance's removal does on the host, so a
// handler fires on an item leaving for_each only when that removal deletes
// something:
//
//	k => { revision = v.revision, on_remove = try(v.on_remove, "forget") }
func hostInstances(step hclsyntax.Expression, rng hcl.Range, withRemoval bool) hclsyntax.Expression {
	local := func(name string) *hclsyntax.ScopeTraversalExpr {
		return &hclsyntax.ScopeTraversalExpr{Traversal: hcl.Traversal{hcl.TraverseRoot{Name: name, SrcRange: rng}}, SrcRange: rng}
	}
	prefix := &hclsyntax.TemplateExpr{
		Parts:    []hclsyntax.Expression{eachTraversal("key", rng), &hclsyntax.LiteralValueExpr{Val: cty.StringVal("/"), SrcRange: rng}},
		SrcRange: rng,
	}
	revision := &hclsyntax.ScopeTraversalExpr{
		Traversal: hcl.Traversal{hcl.TraverseRoot{Name: "v", SrcRange: rng}, hcl.TraverseAttr{Name: "revision", SrcRange: rng}},
		SrcRange:  rng,
	}
	var val hclsyntax.Expression = revision
	if withRemoval {
		lit := func(s string) *hclsyntax.LiteralValueExpr {
			return &hclsyntax.LiteralValueExpr{Val: cty.StringVal(s), SrcRange: rng}
		}
		onRemove := &hclsyntax.ScopeTraversalExpr{
			Traversal: hcl.Traversal{hcl.TraverseRoot{Name: "v", SrcRange: rng}, hcl.TraverseAttr{Name: "on_remove", SrcRange: rng}},
			SrcRange:  rng,
		}
		val = &hclsyntax.ObjectConsExpr{
			Items: []hclsyntax.ObjectConsItem{
				{KeyExpr: lit("revision"), ValueExpr: revision},
				// A step type without on_remove only forgets.
				{KeyExpr: lit("on_remove"), ValueExpr: &hclsyntax.FunctionCallExpr{
					Name: "try", Args: []hclsyntax.Expression{onRemove, lit("forget")},
					NameRange: rng, OpenParenRange: rng, CloseParenRange: rng,
				}},
			},
			SrcRange: rng, OpenRange: rng,
		}
	}
	return &hclsyntax.ForExpr{
		KeyVar:   "k",
		ValVar:   "v",
		CollExpr: step,
		KeyExpr:  local("k"),
		ValExpr:  val,
		CondExpr: &hclsyntax.FunctionCallExpr{
			Name: "startswith", Args: []hclsyntax.Expression{local("k"), prefix},
			NameRange: rng, OpenParenRange: rng, CloseParenRange: rng,
		},
		SrcRange: rng, OpenRange: rng, CloseRange: rng,
	}
}

// hostInstance is a handler's trigger for a step with when: the step's
// revision on the handler's host, or nothing where when skipped it.
//
//	{ for k, v in STEP : k => v.revision if k == each.key }
//
// withRemoval is as for hostInstances: when turning false removes the
// instance, and that fires a handler only if the removal deletes something.
func hostInstance(step hclsyntax.Expression, rng hcl.Range, withRemoval bool) hclsyntax.Expression {
	e := hostInstances(step, rng, withRemoval).(*hclsyntax.ForExpr)
	e.CondExpr = &hclsyntax.BinaryOpExpr{
		LHS:      &hclsyntax.ScopeTraversalExpr{Traversal: hcl.Traversal{hcl.TraverseRoot{Name: "k", SrcRange: rng}}, SrcRange: rng},
		Op:       hclsyntax.OpEqual,
		RHS:      eachTraversal("key", rng),
		SrcRange: rng,
	}
	return e
}

// loopRefs walks a step's module attributes and blocks. In a looping step
// it rewrites each.* and item.* onto the instance object; in any other step
// it reports item, which only means something with for_each.
func loopRefs(attrs hclsyntax.Attributes, blocks hclsyntax.Blocks, looping bool) hcl.Diagnostics {
	var diags hcl.Diagnostics
	visit := func(n hclsyntax.Node) hcl.Diagnostics {
		var diags hcl.Diagnostics
		switch e := n.(type) {
		case *hclsyntax.ForExpr:
			for _, v := range []string{e.KeyVar, e.ValVar} {
				if looping && (v == "each" || v == "item") {
					rng := e.SrcRange
					diags = append(diags, &hcl.Diagnostic{
						Severity: hcl.DiagError,
						Summary:  "Name taken in a looping step",
						Detail:   fmt.Sprintf("Inside a step with for_each, %q already means something. Name the for expression's variable something else.", v),
						Subject:  &rng,
					})
				}
			}
		case *hclsyntax.ScopeTraversalExpr:
			diags = append(diags, rewriteLoopRef(e, looping)...)
		}
		return diags
	}
	for _, a := range attrs {
		diags = append(diags, hclsyntax.VisitAll(a.Expr, visit)...)
	}
	for _, b := range blocks {
		diags = append(diags, hclsyntax.VisitAll(b.Body, visit)...)
	}
	return diags
}

// rewritten remembers the references already mapped onto the instance
// object. The parser caches files, so a circuit can be lowered more than
// once over the same syntax tree, and a second rewrite would nest them.
var rewritten sync.Map // *hclsyntax.ScopeTraversalExpr => struct{}

func rewriteLoopRef(e *hclsyntax.ScopeTraversalExpr, looping bool) hcl.Diagnostics {
	if _, done := rewritten.Load(e); done {
		return nil
	}
	t := e.Traversal
	root := t.RootName()
	if root != "each" && root != "item" {
		return nil
	}
	rng := e.SrcRange
	if root == "item" && !looping {
		return hcl.Diagnostics{{
			Severity: hcl.DiagError,
			Summary:  "item outside a looping step",
			Detail:   "item.key and item.value only exist in a step with for_each.",
			Subject:  &rng,
		}}
	}
	if !looping {
		return nil
	}
	var name string
	if len(t) > 1 {
		if a, isAttr := t[1].(hcl.TraverseAttr); isAttr {
			name = a.Name
		}
	}
	targets := map[string]map[string]string{
		"each": {"key": "host_key", "value": "host"},
		"item": {"key": "item_key", "value": "item"},
	}
	field, known := targets[root][name]
	if !known {
		return hcl.Diagnostics{{
			Severity: hcl.DiagError,
			Summary:  fmt.Sprintf("Invalid %s reference", root),
			Detail:   fmt.Sprintf("Use %s.key or %s.value.", root, root),
			Subject:  &rng,
		}}
	}
	sr := t[0].SourceRange()
	rewritten.Store(e, struct{}{})
	e.Traversal = append(hcl.Traversal{
		hcl.TraverseRoot{Name: "each", SrcRange: sr},
		hcl.TraverseAttr{Name: "value", SrcRange: sr},
		hcl.TraverseAttr{Name: field, SrcRange: sr},
	}, t[2:]...)
	return nil
}

// eachMeansHost evaluates expr, from the circuit's ssh block, with each
// bound to the host as in a plain step. The ssh block's syntax is shared by
// every step, so it is wrapped rather than rewritten in place:
//
//	[for each in [{ key = each.value.host_key, value = each.value.host }] : expr][0]
func eachMeansHost(expr hclsyntax.Expression, rng hcl.Range) hclsyntax.Expression {
	lit := func(v cty.Value) *hclsyntax.LiteralValueExpr {
		return &hclsyntax.LiteralValueExpr{Val: v, SrcRange: rng}
	}
	host := &hclsyntax.ObjectConsExpr{
		Items: []hclsyntax.ObjectConsItem{
			{KeyExpr: lit(cty.StringVal("key")), ValueExpr: eachPath(rng, "value", "host_key")},
			{KeyExpr: lit(cty.StringVal("value")), ValueExpr: eachPath(rng, "value", "host")},
		},
		SrcRange: rng, OpenRange: rng,
	}
	return &hclsyntax.IndexExpr{
		Collection: &hclsyntax.ForExpr{
			ValVar:   "each",
			CollExpr: &hclsyntax.TupleConsExpr{Exprs: []hclsyntax.Expression{host}, SrcRange: rng, OpenRange: rng},
			ValExpr:  expr,
			SrcRange: rng, OpenRange: rng, CloseRange: rng,
		},
		Key:      lit(cty.Zero),
		SrcRange: rng, OpenRange: rng, BracketRange: rng,
	}
}

// checkedHosts is a circuit's hosts that rejects host objects setting an ssh
// setting only the ssh block takes, such as become, which would otherwise do
// nothing.
type checkedHosts struct {
	hcl.Expression
}

func (h *checkedHosts) Functions() []hcl.Traversal { return exprFunctions(h.Expression) }

func (h *checkedHosts) Value(ctx *hcl.EvalContext) (cty.Value, hcl.Diagnostics) {
	v, diags := h.Expression.Value(ctx)
	if diags.HasErrors() || v.IsNull() {
		return v, diags
	}
	rejected := map[string]bool{}
	for _, name := range sshOnly {
		rejected[name] = true
	}
	check := func(who string, ty cty.Type) {
		if !ty.IsObjectType() {
			return
		}
		var names []string
		for _, name := range sortedAttrs(ty) {
			if rejected[name] {
				names = append(names, fmt.Sprintf("%q", name))
			}
		}
		if len(names) == 0 {
			return
		}
		rng := h.Range()
		last := len(hostOverrides) - 1
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "Unsupported field in host object",
			Detail: fmt.Sprintf("%s sets %s, which only the circuit's ssh block takes. A host object can set address, %s and %s, plus any fields of your own to read with each.value.",
				who, strings.Join(names, ", "), strings.Join(hostOverrides[:last], ", "), hostOverrides[last]),
			Subject: &rng,
		})
	}
	switch ty := v.Type(); {
	case ty.IsMapType():
		check("A host", ty.ElementType())
	case ty.IsObjectType():
		for _, name := range sortedAttrs(ty) {
			check(fmt.Sprintf("Host %q", name), ty.AttributeType(name))
		}
	}
	return v, diags
}

func sortedAttrs(ty cty.Type) []string {
	names := make([]string, 0, len(ty.AttributeTypes()))
	for name := range ty.AttributeTypes() {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
