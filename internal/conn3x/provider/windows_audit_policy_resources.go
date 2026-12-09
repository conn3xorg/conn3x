// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

func winAuditPolicySchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: winExperimental + "One advanced audit policy subcategory on a Windows host, the setting auditpol.exe shows: whether successes and failures are audited. A setting left unset is left as it is.",
		Attributes: map[string]*configschema.Attribute{
			"id":          {Type: cty.String, Computed: true},
			"revision":    revisionAttr(),
			"subcategory": {Type: cty.String, Required: true, Description: "The subcategory's English name, such as Logon, which works in every language; its name in the host's language; or its GUID, such as {0CCE9215-69AE-11D9-BED3-505054503030}."},
			"success":     {Type: cty.Bool, Optional: true, Description: "Whether successes are audited."},
			"failure":     {Type: cty.Bool, Optional: true, Description: "Whether failures are audited."},
			"guid":        {Type: cty.String, Computed: true, Description: "The subcategory's GUID, which reads and writes use."},
			"in_sync":     {Type: cty.Bool, Computed: true, Description: "Whether the subcategory had every setting at the last refresh."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func winAuditPolicyFrom(v cty.Value) windows.AuditPolicy {
	p := windows.AuditPolicy{Subcategory: stringOr(v.GetAttr("subcategory"), "")}
	if b := v.GetAttr("success"); known(b) {
		x := b.True()
		p.Success = &x
	}
	if b := v.GetAttr("failure"); known(b) {
		x := b.True()
		p.Failure = &x
	}
	return p
}

// winAuditTarget is what a read names: the GUID once it's known, so a
// localised name is resolved only once.
func winAuditTarget(v cty.Value) string {
	return stringOr(v.GetAttr("guid"), stringOr(v.GetAttr("subcategory"), ""))
}

func validateWinAuditPolicy(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() || !settled(cfg) {
		return diags
	}
	if err := winAuditPolicyFrom(cfg).Validate(); err != nil {
		diags = diags.Append(attrError("subcategory", err.Error()))
	}
	return diags
}

func planWinAuditPolicy(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	resp := planSyncedFold(req, "windows_audit_policy", []string{"subcategory"}, []string{"success", "failure"})
	if resp.PlannedState.IsNull() {
		return resp
	}
	vals := resp.PlannedState.AsValueMap()
	if req.PriorState.IsNull() || len(resp.RequiresReplace) > 0 {
		vals["guid"] = cty.UnknownVal(cty.String)
	} else {
		vals["guid"] = req.PriorState.GetAttr("guid")
	}
	resp.PlannedState = cty.ObjectVal(vals)
	return resp
}

func readWinAuditPolicy(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	resp := providers.ReadResourceResponse{NewState: req.PriorState}
	if req.PriorState.IsNull() {
		return resp
	}
	h, err := winHost(ctx, req.PriorState.GetAttr("ssh"))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
		return resp
	}
	a, err := windows.ReadAuditPolicy(ctx, h.raw(), winAuditTarget(req.PriorState))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_audit_policy: %w", err))
		return resp
	}
	vals := withSync(req.PriorState, winAuditPolicyFrom(req.PriorState).Matches(a)).AsValueMap()
	vals["guid"] = cty.StringVal(a.GUID)
	resp.NewState = cty.ObjectVal(vals)
	return resp
}

func applyWinAuditPolicy(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	var resp providers.ApplyResourceChangeResponse
	// Removing the step leaves the setting as it is: there's no "absent"
	// audit setting, and Windows' own default differs by subcategory.
	if req.PlannedState.IsNull() {
		resp.NewState = req.PlannedState
		return resp
	}
	fail := func(err error) providers.ApplyResourceChangeResponse {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_audit_policy: %w", err))
		return resp
	}
	p := winAuditPolicyFrom(req.PlannedState)
	if err := p.Validate(); err != nil {
		return fail(err)
	}
	h, err := winHost(ctx, req.PlannedState.GetAttr("ssh"))
	if err != nil {
		return fail(err)
	}
	target := p.Subcategory
	if g := req.PlannedState.GetAttr("guid"); known(g) {
		target = g.AsString()
	}
	a, err := windows.ReadAuditPolicy(ctx, h.raw(), target)
	if err != nil {
		return fail(err)
	}
	if !p.Matches(a) {
		if err := windows.ApplyAuditPolicy(ctx, h.raw(), p, a.GUID); err != nil {
			return fail(err)
		}
		if a, err = windows.ReadAuditPolicy(ctx, h.raw(), a.GUID); err != nil {
			return fail(err)
		}
		if !p.Matches(a) {
			return fail(fmt.Errorf("%s isn't set as configured; a Group Policy may set it", p.Subcategory))
		}
	}
	vals := withSync(req.PlannedState, true).AsValueMap()
	vals["guid"] = cty.StringVal(a.GUID)
	resp.NewState = cty.ObjectVal(vals)
	return resp
}
