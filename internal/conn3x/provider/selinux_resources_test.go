// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/providers"
)

func TestSELinuxPlan(t *testing.T) {
	for rt, c := range map[string]struct {
		key, setting  string
		before, after cty.Value
	}{
		"conn3x_selinux_boolean":  {"name", "value", cty.False, cty.True},
		"conn3x_selinux_fcontext": {"target", "setype", cty.StringVal("var_t"), cty.StringVal("httpd_sys_content_t")},
	} {
		r := resourceTypes[rt]
		keyVal := cty.StringVal("/srv/www(/.*)?")
		if c.key == "name" {
			keyVal = cty.StringVal("httpd_can_network_connect")
		}
		cfg := objFor(r.schema(), map[string]cty.Value{c.key: keyVal, c.setting: c.before})
		created := r.plan(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(cfg.Type()), ProposedNewState: cfg, Config: cfg}).PlannedState
		if got := created.GetAttr("id"); !got.RawEquals(cty.StringVal("203.0.113.10:" + rt[len("conn3x_"):] + ":" + keyVal.AsString())) {
			t.Errorf("%s: id = %#v", rt, got)
		}
		prior := withSync(created, true)
		next := objFor(r.schema(), map[string]cty.Value{c.key: keyVal, c.setting: c.after})
		resp := r.plan(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: next, Config: next})
		if len(resp.RequiresReplace) != 0 || resp.PlannedState.GetAttr("in_sync").IsKnown() {
			t.Errorf("%s: changing %s must update in place: %v", rt, c.setting, resp.RequiresReplace)
		}
	}
}

func TestSELinuxValidate(t *testing.T) {
	for rt, cfg := range map[string]map[string]cty.Value{
		"conn3x_selinux_boolean":  {"name": cty.StringVal("bad name"), "value": cty.True},
		"conn3x_selinux_fcontext": {"target": cty.StringVal("srv/www"), "setype": cty.StringVal("httpd_sys_content_t")},
	} {
		if diags := resourceTypes[rt].validate(objFor(resourceTypes[rt].schema(), cfg)); !diags.HasErrors() {
			t.Errorf("%s accepted %v", rt, cfg)
		}
	}
}

// One mode per host, so the id is the host's, and a change of mode is an
// update that doesn't know yet whether it takes a reboot.
func TestSELinuxModePlan(t *testing.T) {
	r := resourceTypes["conn3x_selinux_mode"]
	cfg := objFor(r.schema(), map[string]cty.Value{"mode": cty.StringVal("enforcing")})
	created := r.plan(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(cfg.Type()), ProposedNewState: cfg, Config: cfg}).PlannedState
	if got := created.GetAttr("id"); !got.RawEquals(cty.StringVal("203.0.113.10:selinux_mode")) {
		t.Errorf("id = %#v", got)
	}
	prior := withSync(withReboot(created, false), true)
	next := objFor(r.schema(), map[string]cty.Value{"mode": cty.StringVal("permissive")})
	resp := r.plan(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: next, Config: next})
	if len(resp.RequiresReplace) != 0 || resp.PlannedState.GetAttr("reboot_required").IsKnown() {
		t.Errorf("replace %v, planned %#v", resp.RequiresReplace, resp.PlannedState)
	}
	if diags := r.validate(objFor(r.schema(), map[string]cty.Value{"mode": cty.StringVal("disabled")})); !diags.HasErrors() {
		t.Error("accepted disabled")
	}
}

// A domain is the step's identity: changing it replaces the step. Removal
// makes the domain enforcing again unless on_remove says forget.
func TestSELinuxPermissivePlan(t *testing.T) {
	r := resourceTypes["conn3x_selinux_permissive"]
	cfg := objFor(r.schema(), map[string]cty.Value{"domain": cty.StringVal("httpd_t")})
	created := r.plan(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(cfg.Type()), ProposedNewState: cfg, Config: cfg}).PlannedState
	if got := created.GetAttr("id"); !got.RawEquals(cty.StringVal("203.0.113.10:selinux_permissive:httpd_t")) {
		t.Errorf("id = %#v", got)
	}
	if got := created.GetAttr("on_remove"); !got.RawEquals(cty.StringVal(onRemoveDelete)) {
		t.Errorf("on_remove = %#v, want delete", got)
	}
	prior := withSync(created, true)
	same := r.plan(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: cfg, Config: cfg})
	if s := same.PlannedState.GetAttr("in_sync"); len(same.RequiresReplace) != 0 || !s.IsKnown() || s.False() {
		t.Errorf("an unchanged step planned a change: %v %#v", same.RequiresReplace, s)
	}
	next := objFor(r.schema(), map[string]cty.Value{"domain": cty.StringVal("sshd_t")})
	if resp := r.plan(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: next, Config: next}); len(resp.RequiresReplace) != 1 {
		t.Errorf("changing domain must replace: %v", resp.RequiresReplace)
	}
	for _, bad := range []map[string]cty.Value{
		{"domain": cty.StringVal("httpd")},
		{"domain": cty.StringVal("httpd_t; reboot")},
		{"domain": cty.StringVal("httpd_t"), "on_remove": cty.StringVal("keep")},
	} {
		if diags := r.validate(objFor(r.schema(), bad)); !diags.HasErrors() {
			t.Errorf("accepted %v", bad)
		}
	}
	if diags := r.validate(cfg); diags.HasErrors() {
		t.Error(diags.Err())
	}
}
