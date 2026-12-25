// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

func objFor(schema providers.Schema, attrs map[string]cty.Value) cty.Value {
	ty := schema.Block.ImpliedType()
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

// A host has one hostname and one time zone, so changing either is an
// update in place, never a replacement.
func TestSingletonPlanUpdatesInPlace(t *testing.T) {
	for _, rt := range []string{"conn3x_hostname", "conn3x_timezone"} {
		schema := resourceTypes[rt].schema()
		prior := objFor(schema, map[string]cty.Value{
			"id": cty.StringVal("203.0.113.10:" + rt[len("conn3x_"):]), "name": cty.StringVal("old"), "in_sync": cty.True,
		})
		cfg := objFor(schema, map[string]cty.Value{"name": cty.StringVal("new")})
		resp := resourceTypes[rt].plan(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: cfg, Config: cfg})
		if len(resp.RequiresReplace) != 0 {
			t.Errorf("%s: name change requires replace: %v", rt, resp.RequiresReplace)
		}
		if got := resp.PlannedState.GetAttr("id"); !got.RawEquals(prior.GetAttr("id")) {
			t.Errorf("%s: id = %#v", rt, got)
		}
		if resp.PlannedState.GetAttr("in_sync").IsKnown() {
			t.Errorf("%s: a changed name must plan an update", rt)
		}

		same := resourceTypes[rt].plan(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: prior, Config: prior})
		if !same.PlannedState.GetAttr("in_sync").RawEquals(cty.True) {
			t.Errorf("%s: unchanged and in sync must plan nothing", rt)
		}
	}
}

func TestSysctlNameChangeReplaces(t *testing.T) {
	schema := sysctlSchema()
	prior := objFor(schema, map[string]cty.Value{
		"id": cty.StringVal("203.0.113.10:sysctl:vm.swappiness"), "name": cty.StringVal("vm.swappiness"),
		"value": cty.StringVal("10"), "on_remove": cty.StringVal("forget"), "in_sync": cty.True,
	})
	cfg := objFor(schema, map[string]cty.Value{"name": cty.StringVal("vm.overcommit_memory"), "value": cty.StringVal("10")})
	if resp := planSysctl(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: cfg, Config: cfg}); len(resp.RequiresReplace) != 1 {
		t.Fatalf("RequiresReplace = %v", resp.RequiresReplace)
	}
}

func TestSystemValidate(t *testing.T) {
	for rt, cfg := range map[string]map[string]cty.Value{
		"conn3x_sysctl":     {"name": cty.StringVal("ip_forward"), "value": cty.StringVal("1")},
		"conn3x_hostname":   {"name": cty.StringVal("web_1")},
		"conn3x_timezone":   {"name": cty.StringVal("../etc/shadow")},
		"conn3x_locale_gen": {"name": cty.StringVal("de_DE;rm")},
	} {
		if diags := resourceTypes[rt].validate(objFor(resourceTypes[rt].schema(), cfg)); !diags.HasErrors() {
			t.Errorf("%s accepted %v", rt, cfg)
		}
	}
	// locale_gen also rejects invalid state and on_remove values.
	for _, cfg := range []map[string]cty.Value{
		{"name": cty.StringVal("de_DE.UTF-8"), "state": cty.StringVal("latest")},
		{"name": cty.StringVal("de_DE.UTF-8"), "on_remove": cty.StringVal("purge")},
	} {
		if diags := validateLocaleGen(objFor(localeGenSchema(), cfg)); !diags.HasErrors() {
			t.Errorf("conn3x_locale_gen accepted %v", cfg)
		}
	}
	for _, cfg := range []map[string]cty.Value{
		{"name": cty.StringVal("de_DE.UTF-8")},
		{"name": cty.StringVal("de_DE.UTF-8"), "state": cty.StringVal("present")},
		{"name": cty.StringVal("de_DE.UTF-8"), "state": cty.StringVal("absent"), "on_remove": cty.StringVal("delete")},
	} {
		if diags := validateLocaleGen(objFor(localeGenSchema(), cfg)); diags.HasErrors() {
			t.Errorf("conn3x_locale_gen rejected %v: %v", cfg, diags.Err())
		}
	}
}

func TestLocaleGenPlan(t *testing.T) {
	schema := localeGenSchema()
	prior := objFor(schema, map[string]cty.Value{
		"id": cty.StringVal("203.0.113.10:locale_gen:de_DE.UTF-8"), "name": cty.StringVal("de_DE.UTF-8"),
		"state": cty.StringVal("present"), "on_remove": cty.StringVal("forget"), "in_sync": cty.True,
	})

	// Changing name replaces.
	renamed := objFor(schema, map[string]cty.Value{"name": cty.StringVal("fr_FR.UTF-8"), "state": cty.StringVal("present")})
	if resp := planLocaleGen(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: renamed, Config: renamed}); len(resp.RequiresReplace) != 1 {
		t.Fatalf("name change RequiresReplace = %v, want 1", resp.RequiresReplace)
	}

	// Changing state updates in place.
	absent := objFor(schema, map[string]cty.Value{"name": cty.StringVal("de_DE.UTF-8"), "state": cty.StringVal("absent")})
	resp := planLocaleGen(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: absent, Config: absent})
	if len(resp.RequiresReplace) != 0 {
		t.Fatalf("state change RequiresReplace = %v, want 0", resp.RequiresReplace)
	}
	if resp.PlannedState.GetAttr("in_sync").IsKnown() {
		t.Fatal("state change must plan an update (unknown in_sync)")
	}

	// Unchanged and in sync plans nothing.
	same := planLocaleGen(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: prior, Config: prior})
	if !same.PlannedState.GetAttr("in_sync").RawEquals(cty.True) {
		t.Fatal("unchanged and in sync must plan nothing")
	}
}

// On the Red Hat family (no locale-gen), destroying a locale_gen step with
// on_remove = "delete" warns and forgets the step rather than blocking destroy.
func TestLocaleGenDestroyWithoutLocaleGenWarnsAndForgets(t *testing.T) {
	rh := unitHost(t, (&unitScripts{}).
		on("locale -a", "C\nC.utf8\nPOSIX\nde_DE.utf8\n").
		on("command -v locale-gen", "").
		answer)
	schema := localeGenSchema()
	prior := eosStep("conn3x_locale_gen", map[string]cty.Value{
		"id":        cty.StringVal("127.0.0.1:locale_gen:de_DE.UTF-8"),
		"name":      cty.StringVal("de_DE.UTF-8"),
		"state":     cty.StringVal("present"),
		"on_remove": cty.StringVal(onRemoveDelete),
		"in_sync":   cty.True,
	}, rh)
	resp := applyLocaleGen(context.Background(), providers.ApplyResourceChangeRequest{
		PriorState:   prior,
		PlannedState: cty.NullVal(schema.Block.ImpliedType()),
		Config:       cty.NullVal(schema.Block.ImpliedType()),
	})
	if resp.Diagnostics.HasErrors() {
		t.Fatalf("destroy failed on Red Hat host: %v", resp.Diagnostics.Err())
	}
	if !resp.NewState.IsNull() {
		t.Fatalf("NewState = %#v, want null", resp.NewState)
	}
	if len(resp.Diagnostics) != 1 || resp.Diagnostics[0].Severity() != tfdiags.Warning || !strings.Contains(resp.Diagnostics[0].Description().Summary, "glibc-langpack-de") {
		t.Fatalf("diagnostics = %v, want single warning naming glibc-langpack-de", resp.Diagnostics)
	}
}

// Destroying a built-in locale with on_remove = "delete" warns and forgets
// the step rather than blocking destroy.
func TestLocaleGenDestroyBuiltinWarnsAndForgets(t *testing.T) {
	h := unitHost(t, (&unitScripts{}).
		on("locale -a", "C\nC.utf8\nPOSIX\n").
		answer)
	schema := localeGenSchema()
	prior := eosStep("conn3x_locale_gen", map[string]cty.Value{
		"id":        cty.StringVal("127.0.0.1:locale_gen:C.UTF-8"),
		"name":      cty.StringVal("C.UTF-8"),
		"state":     cty.StringVal("present"),
		"on_remove": cty.StringVal(onRemoveDelete),
		"in_sync":   cty.True,
	}, h)
	resp := applyLocaleGen(context.Background(), providers.ApplyResourceChangeRequest{
		PriorState:   prior,
		PlannedState: cty.NullVal(schema.Block.ImpliedType()),
		Config:       cty.NullVal(schema.Block.ImpliedType()),
	})
	if resp.Diagnostics.HasErrors() {
		t.Fatalf("destroy failed for built-in locale: %v", resp.Diagnostics.Err())
	}
	if !resp.NewState.IsNull() {
		t.Fatalf("NewState = %#v, want null", resp.NewState)
	}
	if len(resp.Diagnostics) != 1 || resp.Diagnostics[0].Severity() != tfdiags.Warning || !strings.Contains(resp.Diagnostics[0].Description().Summary, "built in") {
		t.Fatalf("diagnostics = %v, want single warning mentioning built in", resp.Diagnostics)
	}
}
