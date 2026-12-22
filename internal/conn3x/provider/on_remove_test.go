// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"regexp"
	"sort"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/plans/objchange"
	"github.com/opentofu/opentofu/internal/providers"
)

var onRemoveDefault = regexp.MustCompile(`"(\w+)" \(default\)`)
var onRemoveValue = regexp.MustCompile(`"(forget|delete|absent|leave)"`)

// Leaving on_remove out of a circuit plans the step's documented default,
// whatever the prior state holds, for every step that has on_remove.
func TestOnRemoveLeftOutPlansDefault(t *testing.T) {
	p, _ := New()
	// Cancelled, so the steps that read the host at plan don't dial it.
	offline, cancel := context.WithCancel(ctx)
	cancel()
	schemas := resourceSchemas()
	var names []string
	for name, s := range schemas {
		if _, ok := s.Block.Attributes["on_remove"]; ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	// What a step needs beyond placeholders to plan at all.
	attrs := map[string]map[string]cty.Value{
		"conn3x_file":           {"content": cty.StringVal("x")},
		"conn3x_windows_file":   {"content": cty.StringVal("x")},
		"conn3x_directory_copy": {"source": cty.StringVal(t.TempDir())},
	}
	if len(names) < 100 {
		t.Fatalf("only %d steps have on_remove", len(names))
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("PANIC %v", r)
				}
			}()
			block := schemas[name].Block
			desc := block.Attributes["on_remove"].Description
			m := onRemoveDefault.FindStringSubmatch(desc)
			if m == nil {
				t.Fatalf("on_remove's description names no default: %q", desc)
			}
			def, other := cty.StringVal(m[1]), cty.NilVal
			for _, v := range onRemoveValue.FindAllStringSubmatch(desc, -1) {
				if v[1] != m[1] {
					other = cty.StringVal(v[1])
					break
				}
			}
			if other == cty.NilVal {
				t.Fatalf("on_remove's description names no other value: %q", desc)
			}
			cfg := stepConfig(name, attrs[name], cty.StringVal("203.0.113.10"))
			plan := func(prior, cfg cty.Value) cty.Value {
				t.Helper()
				resp := p.PlanResourceChange(offline, providers.PlanResourceChangeRequest{
					TypeName: name, PriorState: prior, Config: cfg,
					ProposedNewState: objchange.ProposedNew(block, prior, cfg),
				})
				if resp.Diagnostics.HasErrors() {
					t.Fatalf("plan: %s", resp.Diagnostics.Err())
				}
				for _, err := range objchange.AssertPlanValid(block, prior, cfg, resp.PlannedState) {
					t.Errorf("invalid plan: %s", err)
				}
				return resp.PlannedState
			}
			created := plan(cty.NullVal(block.ImpliedType()), cfg)
			if got := created.GetAttr("on_remove"); !got.RawEquals(def) {
				t.Fatalf("create: on_remove = %#v, want %#v", got, def)
			}
			prior := applied(created)
			for _, c := range []struct {
				prior, set, want cty.Value
			}{
				{other, cty.NullVal(cty.String), def}, // the line removed
				{def, cty.NullVal(cty.String), def},   // never set
				{def, other, other},                   // set
				{other, def, def},
				{other, cty.UnknownVal(cty.String), cty.UnknownVal(cty.String)},
			} {
				got := plan(onRemove(prior, c.prior), onRemove(cfg, c.set)).GetAttr("on_remove")
				if !got.RawEquals(c.want) {
					t.Errorf("prior %#v, config %#v: on_remove = %#v, want %#v", c.prior, c.set, got, c.want)
				}
			}
		})
	}
}

// An imported step records the on_remove its planner defaults to, so a
// circuit that leaves the line out plans no change to it after an import.
func TestOnRemoveImportedSettles(t *testing.T) {
	for _, c := range []struct{ typeName, args, want string }{
		{"conn3x_authorized_key", `{"user":"deploy","key":"ssh-ed25519 AAAA deploy"}`, onRemoveDelete},
		{"conn3x_authorized_key", `{"user":"deploy","key":"ssh-ed25519 AAAA deploy","exclusive":true}`, onRemoveForget},
		{"conn3x_firewalld", `{"port":"8080/tcp"}`, onRemoveDelete},
		{"conn3x_package", `{"name":"nginx"}`, onRemoveForget},
	} {
		_, v, err := importPrior(c.typeName, `{"v":1,"key":"web1","ssh":`+testSSH+`,"args":`+c.args+`}`)
		if err != nil {
			t.Fatalf("%s %s: %v", c.typeName, c.args, err)
		}
		if got := v.GetAttr("on_remove"); !got.RawEquals(cty.StringVal(c.want)) {
			t.Errorf("%s %s: imported on_remove = %#v, want %q", c.typeName, c.args, got, c.want)
		}
		cfg := onRemove(v, cty.NullVal(cty.String))
		req := onRemoveFromConfig(providers.PlanResourceChangeRequest{TypeName: c.typeName, PriorState: v, ProposedNewState: v, Config: cfg})
		if got := resourceTypes[c.typeName].plan(req).PlannedState.GetAttr("on_remove"); !got.RawEquals(v.GetAttr("on_remove")) {
			t.Errorf("%s %s: plan after import: on_remove = %#v, want %#v", c.typeName, c.args, got, v.GetAttr("on_remove"))
		}
	}
	// Every type import defaults to delete is one whose docs say so.
	for name := range importable {
		a, ok := resourceSchemas()[name].Block.Attributes["on_remove"]
		if !ok {
			continue
		}
		if m := onRemoveDefault.FindStringSubmatch(a.Description); m == nil || (m[1] == onRemoveDelete) != importDeletes[name] {
			t.Errorf("%s: documented default %v, import defaults to delete: %v", name, m, importDeletes[name])
		}
	}
}

// A request with no config, as some unit tests send, plans from the
// proposed value rather than panicking.
func TestOnRemoveFromConfigNoConfig(t *testing.T) {
	proposed := cty.ObjectVal(map[string]cty.Value{"on_remove": cty.StringVal("forget")})
	for _, cfg := range []cty.Value{cty.NilVal, cty.NullVal(proposed.Type()), cty.UnknownVal(proposed.Type())} {
		got := onRemoveFromConfig(providers.PlanResourceChangeRequest{ProposedNewState: proposed, Config: cfg})
		if !got.ProposedNewState.RawEquals(proposed) {
			t.Errorf("config %#v: proposed became %#v", cfg, got.ProposedNewState)
		}
	}
	if got := onRemoveFromConfig(providers.PlanResourceChangeRequest{}); got.ProposedNewState != cty.NilVal {
		t.Errorf("empty request: proposed became %#v", got.ProposedNewState)
	}
}

// onRemove is obj with on_remove set to v.
func onRemove(obj, v cty.Value) cty.Value {
	vals := obj.AsValueMap()
	vals["on_remove"] = v
	return cty.ObjectVal(vals)
}

// applied is a planned state as an apply might leave it: unknowns null.
func applied(v cty.Value) cty.Value {
	out, _ := cty.Transform(v, func(_ cty.Path, v cty.Value) (cty.Value, error) {
		if !v.IsKnown() {
			return cty.NullVal(v.Type()), nil
		}
		return v, nil
	})
	return out
}
