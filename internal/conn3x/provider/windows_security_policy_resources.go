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

func winSecurityPolicySchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: winExperimental + "One key of a Windows host's local security policy, as secedit exports it, such as MinimumPasswordLength in System Access. A domain Group Policy that sets the key puts it back at its next refresh.",
		Attributes: map[string]*configschema.Attribute{
			"id":       {Type: cty.String, Computed: true},
			"revision": revisionAttr(),
			"section":  {Type: cty.String, Required: true, Description: "The section in secedit's export, such as \"System Access\", \"Event Audit\" or \"Registry Values\". Not \"Privilege Rights\": use windows_user_right."},
			"key":      {Type: cty.String, Required: true, Description: "The key in that section, such as \"MinimumPasswordLength\", or a registry path in Registry Values."},
			"value":    {Type: cty.String, Required: true, Description: "The value as secedit prints it, such as \"14\", \"\\\"Guest\\\"\" or \"4,1\". Quotes around the whole value don't count, and numbers compare as numbers."},
			"current":  {Type: cty.String, Computed: true, Description: "The host's value at the last refresh when it differs from value, null when the section doesn't list the key; value otherwise."},
			"in_sync":  {Type: cty.Bool, Computed: true, Description: "Whether the key had the value at the last refresh."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func winSecurityPolicyFrom(v cty.Value) windows.SecurityPolicy {
	return windows.SecurityPolicy{Section: stringOr(v.GetAttr("section"), ""), Key: stringOr(v.GetAttr("key"), ""), Value: stringOr(v.GetAttr("value"), "")}
}

func validateWinSecurityPolicy(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() {
		return diags
	}
	for _, a := range []string{"section", "key", "value"} {
		if !cfg.GetAttr(a).IsWhollyKnown() {
			return diags
		}
	}
	if err := winSecurityPolicyFrom(cfg).Validate(); err != nil {
		diags = diags.Append(attrError("section", err.Error()))
	}
	return diags
}

// planWinSecurityPolicy plans current as value when the key changes, so the
// plan shows the host's value going to the new one.
func planWinSecurityPolicy(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	resp := planSyncedFold(req, "windows_security_policy", []string{"section", "key"}, []string{"value"})
	if p := resp.PlannedState; !p.IsNull() && !p.GetAttr("in_sync").IsKnown() {
		vals := p.AsValueMap()
		vals["current"] = vals["value"]
		resp.PlannedState = cty.ObjectVal(vals)
	}
	return resp
}

func winSecurityPolicyState(v cty.Value, p windows.SecurityPolicy, a windows.ActualSecurityPolicy) cty.Value {
	vals := withSync(v, p.Matches(a)).AsValueMap()
	switch {
	case p.Matches(a):
		vals["current"] = cty.StringVal(p.Value)
	case a.Exists:
		vals["current"] = cty.StringVal(a.Value)
	default:
		vals["current"] = cty.NullVal(cty.String)
	}
	return cty.ObjectVal(vals)
}

func readWinSecurityPolicy(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	resp := providers.ReadResourceResponse{NewState: req.PriorState}
	if req.PriorState.IsNull() {
		return resp
	}
	h, err := winHost(ctx, req.PriorState.GetAttr("ssh"))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
		return resp
	}
	p := winSecurityPolicyFrom(req.PriorState)
	a, err := windows.ReadSecurityPolicy(ctx, h.raw(), p)
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_security_policy: %w", err))
		return resp
	}
	resp.NewState = winSecurityPolicyState(req.PriorState, p, a)
	return resp
}

func applyWinSecurityPolicy(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	var resp providers.ApplyResourceChangeResponse
	// Removing the step leaves the key as it is: secedit has no "unset".
	if req.PlannedState.IsNull() {
		resp.NewState = req.PlannedState
		return resp
	}
	fail := func(err error) providers.ApplyResourceChangeResponse {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_security_policy: %w", err))
		return resp
	}
	p := winSecurityPolicyFrom(req.PlannedState)
	if err := p.Validate(); err != nil {
		return fail(err)
	}
	h, err := winHost(ctx, req.PlannedState.GetAttr("ssh"))
	if err != nil {
		return fail(err)
	}
	a, err := windows.ReadSecurityPolicy(ctx, h.raw(), p)
	if err != nil {
		return fail(err)
	}
	if !p.Matches(a) {
		if err := windows.ApplySecurityPolicy(ctx, h.raw(), p, a); err != nil {
			return fail(fmt.Errorf("setting %s in [%s]: %w", p.Key, p.Section, err))
		}
		// secedit doesn't fail on a key it doesn't know, so read it back,
		// as Ansible does.
		if a, err = windows.ReadSecurityPolicy(ctx, h.raw(), p); err != nil {
			return fail(err)
		}
		if !a.Exists {
			return fail(fmt.Errorf("[%s] has no key %s after secedit set it, so Windows doesn't know it", a.Section, p.Key))
		}
		if !p.Matches(a) {
			return fail(fmt.Errorf("%s in [%s] is still %s after secedit set it; a domain Group Policy may set it", a.Key, a.Section, a.Value))
		}
	}
	resp.NewState = winSecurityPolicyState(req.PlannedState, p, a)
	return resp
}
