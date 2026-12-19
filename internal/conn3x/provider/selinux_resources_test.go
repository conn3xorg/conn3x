// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/providers"
)

func TestSELinuxPermissiveDestroyHonorsPriorState(t *testing.T) {
	for _, tc := range []struct {
		name       string
		permissive bool
		wantDelete bool
	}{
		{"false leaves later customization", false, false},
		{"true deletes customization", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deleted := false
			ssh := unitHost(t, func(script string) (string, int) {
				if strings.Contains(script, "semanage permissive -l") {
					return "Builtin Permissive Types\nCustomized Permissive Types\nhttpd_t\n", 0
				}
				if strings.Contains(script, "semanage permissive -d ") {
					deleted = true
				}
				return "", 0
			})
			permissive := cty.False
			if tc.permissive {
				permissive = cty.True
			}
			prior := eosStep("conn3x_selinux_permissive", map[string]cty.Value{
				"domain": cty.StringVal("httpd_t"), "permissive": permissive, "on_remove": cty.StringVal(onRemoveDelete),
			}, ssh)
			resp := applySELinuxPermissive(context.Background(), providers.ApplyResourceChangeRequest{
				PriorState: prior, PlannedState: cty.NullVal(prior.Type()),
			})
			if resp.Diagnostics.HasErrors() {
				t.Fatal(resp.Diagnostics.Err())
			}
			if deleted != tc.wantDelete {
				t.Errorf("delete command ran = %t, want %t", deleted, tc.wantDelete)
			}
		})
	}
}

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

func TestSELinuxPermissivePlanAndValidate(t *testing.T) {
	r := resourceTypes["conn3x_selinux_permissive"]
	cfg := objFor(r.schema(), map[string]cty.Value{"domain": cty.StringVal("httpd_t")})
	created := r.plan(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(cfg.Type()), ProposedNewState: cfg, Config: cfg}).PlannedState
	if got := created.GetAttr("id"); !got.RawEquals(cty.StringVal("203.0.113.10:selinux_permissive:httpd_t")) {
		t.Fatalf("id = %#v", got)
	}
	if got := created.GetAttr("permissive"); !got.RawEquals(cty.True) {
		t.Fatalf("permissive default = %#v", got)
	}
	if got := created.GetAttr("on_remove"); !got.RawEquals(cty.StringVal(onRemoveForget)) {
		t.Fatalf("on_remove default = %#v, want forget", got)
	}
	prior := withSync(created, true)
	next := objFor(r.schema(), map[string]cty.Value{"domain": cty.StringVal("httpd_t"), "permissive": cty.False})
	resp := r.plan(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: next, Config: next})
	if len(resp.RequiresReplace) != 0 || resp.PlannedState.GetAttr("in_sync").IsKnown() {
		t.Errorf("changing permissive to false must update in place: replace %v, in_sync %#v", resp.RequiresReplace, resp.PlannedState.GetAttr("in_sync"))
	}
	for _, domain := range []string{"bad-domain_t", "no_suffix"} {
		bad := objFor(r.schema(), map[string]cty.Value{"domain": cty.StringVal(domain)})
		if diags := r.validate(bad); !diags.HasErrors() {
			t.Errorf("accepted domain %q", domain)
		}
	}
	badRemoval := objFor(r.schema(), map[string]cty.Value{"domain": cty.StringVal("httpd_t"), "on_remove": cty.StringVal("purge")})
	if diags := r.validate(badRemoval); !diags.HasErrors() || !strings.Contains(diags.Err().Error(), "on_remove must") {
		t.Errorf("invalid on_remove was accepted: %v", diags.Err())
	}
	if !r.schema().Block.Attributes["in_sync"].Computed || !r.schema().Block.Attributes["id"].Computed {
		t.Fatal("expected in_sync and id to be computed read-only attributes")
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
