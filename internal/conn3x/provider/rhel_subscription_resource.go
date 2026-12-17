// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/rhsm"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

// rhelSubscriptionSchema registers a RHEL host. The key and password are
// write-only and nothing records them, not even an HMAC: a new one alone
// mustn't register the host again.
func rhelSubscriptionSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: "Experimental. A Red Hat Enterprise Linux host registered with Red Hat Subscription Management, so dnf has its repositories.",
		Attributes: map[string]*configschema.Attribute{
			"id":                {Type: cty.String, Computed: true},
			"revision":          revisionAttr(),
			"org_id":            {Type: cty.String, Optional: true, Description: "The organization to register in. Required with activation_key_wo; with username, needed only when the user is in more than one."},
			"activation_key_wo": {Type: cty.String, Optional: true, WriteOnly: true, Sensitive: true, Description: "Activation key, or several comma-separated. Set this or password_wo. Never stored in state, and it reaches the host only on stdin."},
			"username":          {Type: cty.String, Optional: true, Description: "Red Hat login to register with, with password_wo."},
			"password_wo":       {Type: cty.String, Optional: true, WriteOnly: true, Sensitive: true, Description: "The login's password. Set this or activation_key_wo. Never stored in state, and it reaches the host only on stdin."},
			"on_remove":         {Type: cty.String, Optional: true, Computed: true, Description: "What happens on the host when this step is removed: \"forget\" (default) leaves it registered, \"delete\" unregisters it, which takes its repositories away."},
			"registered":        {Type: cty.Bool, Computed: true, Description: "Whether subscription-manager identity found the host registered."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

// rhelCredentials reads the credentials from config, which alone holds
// the write-only values.
func rhelCredentials(cfg cty.Value) rhsm.Credentials {
	return rhsm.Credentials{
		OrgID:          stringOr(cfg.GetAttr("org_id"), ""),
		ActivationKeys: rhsm.Keys(stringOr(cfg.GetAttr("activation_key_wo"), "")),
		Username:       stringOr(cfg.GetAttr("username"), ""),
		Password:       stringOr(cfg.GetAttr("password_wo"), ""),
	}
}

func validateRHELSubscription(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() || !settled(cfg) {
		return diags
	}
	diags = diags.Append(validateOnRemove(cfg))
	set := func(a string) bool { return !cfg.GetAttr(a).IsNull() }
	switch {
	case set("activation_key_wo") && set("password_wo"):
		diags = diags.Append(attrError("password_wo", "set activation_key_wo or password_wo, not both"))
	case set("activation_key_wo"):
		if !set("org_id") {
			diags = diags.Append(attrError("org_id", "registering with activation_key_wo needs org_id"))
		}
		if set("username") {
			diags = diags.Append(attrError("username", "username goes with password_wo, not activation_key_wo"))
		}
		if len(rhsm.Keys(cfg.GetAttr("activation_key_wo").AsString())) == 0 {
			diags = diags.Append(attrError("activation_key_wo", "activation_key_wo holds no key"))
		}
	case set("password_wo"):
		if cfg.GetAttr("password_wo").AsString() == "" {
			diags = diags.Append(attrError("password_wo", "password_wo must not be empty"))
		}
		if !set("username") {
			diags = diags.Append(attrError("username", "registering with password_wo needs username"))
		}
	default:
		diags = diags.Append(attrError("activation_key_wo", "set org_id and activation_key_wo, or username and password_wo"))
	}
	for _, a := range []string{"org_id", "username"} {
		if v := cfg.GetAttr(a); !v.IsNull() && v.AsString() == "" {
			diags = diags.Append(attrError(a, a+" must not be empty"))
		}
	}
	return diags
}

func planRHELSubscription(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	var resp providers.PlanResourceChangeResponse
	if req.ProposedNewState.IsNull() {
		resp.PlannedState = req.ProposedNewState
		return resp
	}
	vals := req.ProposedNewState.AsValueMap()
	vals["activation_key_wo"] = cty.NullVal(cty.String)
	vals["password_wo"] = cty.NullVal(cty.String)
	if vals["on_remove"].IsNull() {
		vals["on_remove"] = cty.StringVal(defaultOnRemove)
	}
	vals["id"] = planID(req, "rhel_subscription")
	// Refresh recorded whether the host is registered; true plans a change
	// only when it isn't. A new step learns at apply.
	vals["registered"] = cty.True
	if req.PriorState.IsNull() {
		vals["registered"] = cty.UnknownVal(cty.Bool)
	}
	resp.PlannedState = cty.ObjectVal(vals)
	if !req.PriorState.IsNull() {
		// The host keeps the registration it has, so a new org or login
		// replaces the step: with on_remove = "delete" that registers it
		// again in the new one.
		for _, a := range []string{"org_id", "username"} {
			if !req.PriorState.GetAttr(a).RawEquals(vals[a]) {
				resp.RequiresReplace = append(resp.RequiresReplace, cty.GetAttrPath(a))
			}
		}
		if !req.PriorState.GetAttr("ssh").GetAttr("host").RawEquals(req.ProposedNewState.GetAttr("ssh").GetAttr("host")) {
			resp.RequiresReplace = append(resp.RequiresReplace, cty.GetAttrPath("ssh").GetAttr("host"))
		}
	}
	return resp
}

func readRHELSubscription(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	return readPathResource(ctx, req, func(ctx context.Context, h *hostConn, prior cty.Value) (cty.Value, error) {
		ok, err := rhsm.Registered(ctx, h)
		if err != nil {
			return cty.NilVal, rhelError(h, "reading the subscription", err)
		}
		vals := prior.AsValueMap()
		vals["registered"] = cty.BoolVal(ok)
		return cty.ObjectVal(vals), nil
	})
}

// rhelError names the host, which a non-RHEL error needs most.
func rhelError(h *hostConn, doing string, err error) error {
	var nr *rhsm.NotRHELError
	if errors.As(err, &nr) {
		return fmt.Errorf("%s can't be registered: %w", h.host, err)
	}
	return fmt.Errorf("%s: %s: %w", h.host, doing, err)
}

func applyRHELSubscription(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	var resp providers.ApplyResourceChangeResponse
	target := req.PlannedState
	if target.IsNull() {
		resp.NewState = target
		if req.PriorState.IsNull() || req.PriorState.GetAttr("on_remove").AsString() != onRemoveDelete {
			return resp
		}
		target = req.PriorState
	}
	h, err := dialForApply(ctx, target.GetAttr("ssh"))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
		return resp
	}
	if req.PlannedState.IsNull() {
		if err := rhsm.Unregister(ctx, h); err != nil {
			resp.Diagnostics = resp.Diagnostics.Append(rhelError(h, "unregistering", err))
		}
		return resp
	}
	ok, err := rhsm.Registered(ctx, h)
	if err == nil && !ok {
		if err = rhsm.Register(ctx, h, rhelCredentials(req.Config)); err == nil {
			ok, err = rhsm.Registered(ctx, h)
			if err == nil && !ok {
				err = errors.New("registering reported success, but subscription-manager identity says the host isn't registered")
			}
		}
	}
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(rhelError(h, "registering", err))
		return resp
	}
	vals := req.PlannedState.AsValueMap()
	vals["registered"] = cty.True
	resp.NewState = cty.ObjectVal(vals)
	return resp
}
