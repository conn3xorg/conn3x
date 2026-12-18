// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/realm"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

const onRemoveLeave = "leave"

// realmJoinSchema joins a Linux host to a domain. The password is
// write-only and nothing records it: it's needed only to join.
func realmJoinSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: "Experimental. This Linux host joined to an Active Directory domain with realm join, which sets up sssd, nsswitch and PAM so domain accounts can log in. A host in another domain is refused, never moved. Removing the step leaves the host in the domain, unless on_remove is \"leave\".",
		Attributes: map[string]*configschema.Attribute{
			"id":       {Type: cty.String, Computed: true},
			"revision": revisionAttr(),
			"domain":   {Type: cty.String, Required: true, Description: "DNS name of the domain to join, such as ad.example.com. Changing it on a joined step is refused: remove the step and add a new one."},
			"username": {Type: cty.String, Required: true, Description: "Domain account that may join computers, such as joiner, or joiner@AD.EXAMPLE.COM for an account in another domain. Used only when joining."},
			"password_wo": {
				Type: cty.String, Optional: true, WriteOnly: true, Sensitive: true,
				Description: "Password for username. Never stored in plan or state, and it reaches the host only on stdin. Needed to join, and used only then.",
			},
			"ou":            {Type: cty.String, Optional: true, Description: "Distinguished name of the OU for the computer account, such as OU=Linux,DC=ad,DC=example,DC=com. Unset uses the domain's default. Used only when joining."},
			"computer_name": {Type: cty.String, Optional: true, Description: "NetBIOS name for the computer account, up to 15 characters. Unset lets realm derive it from the hostname. Used only when joining."},
			"on_remove":     {Type: cty.String, Optional: true, Computed: true, Description: "What happens when this step is removed: \"forget\" (default) leaves the host joined, \"leave\" runs realm leave, which stops domain logins on it. The computer account stays in the domain either way."},
			"in_sync":       {Type: cty.Bool, Computed: true, Description: "Whether realm list showed the host in this domain at the last refresh."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func realmJoinFrom(v cty.Value) realm.Join {
	return realm.Join{Domain: stringOr(v.GetAttr("domain"), ""), Username: stringOr(v.GetAttr("username"), ""), OU: stringOr(v.GetAttr("ou"), ""), ComputerName: stringOr(v.GetAttr("computer_name"), "")}
}

func validateRealmJoin(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() || !settled(cfg) {
		return diags
	}
	if v := cfg.GetAttr("on_remove"); !v.IsNull() && v.AsString() != onRemoveForget && v.AsString() != onRemoveLeave {
		diags = diags.Append(attrError("on_remove", fmt.Sprintf("on_remove must be %q or %q, not %q", onRemoveForget, onRemoveLeave, v.AsString())))
	}
	if pw := cfg.GetAttr("password_wo"); !pw.IsNull() {
		if err := realm.CheckPassword(pw.AsString()); err != nil {
			diags = diags.Append(attrError("password_wo", err.Error()))
		}
	}
	if attr, err := realmJoinFrom(cfg).Check(); err != nil {
		diags = diags.Append(attrError(attr, err.Error()))
	}
	return diags
}

// planRealmJoin never replaces: the removal half of a replacement would
// run realm leave with on_remove = "leave". A new domain or machine plans
// an update, which sameRealm refuses at apply.
func planRealmJoin(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	resp := planSynced(req, "realm_join", []string{"domain"}, nil)
	resp.RequiresReplace = nil
	if !resp.PlannedState.IsNull() {
		vals := resp.PlannedState.AsValueMap()
		vals["password_wo"] = cty.NullVal(cty.String)
		resp.PlannedState = cty.ObjectVal(vals)
	}
	return resp
}

// sameRealm refuses an update that would make the step another domain or
// another machine's membership.
func sameRealm(prior, planned cty.Value) error {
	was, now := stringOr(prior.GetAttr("domain"), ""), stringOr(planned.GetAttr("domain"), "")
	how := "Remove the step and apply, with on_remove = \"leave\" first if the host should leave, then add a step for the new one"
	if was != now {
		return fmt.Errorf("the step's domain changed from %s to %s. Conn3x never moves a host between domains, since that means leaving the old one. %s", was, now, how)
	}
	if !prior.GetAttr("ssh").GetAttr("host").RawEquals(planned.GetAttr("ssh").GetAttr("host")) || anotherMachine(prior, planned) {
		return fmt.Errorf("the step for %s now reaches another machine than the one it joined. Conn3x never moves a realm_join step, since replacing it can take the old machine out of the domain. %s", now, how)
	}
	return nil
}

func readRealmJoin(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	return readPathResource(ctx, req, func(ctx context.Context, h *hostConn, prior cty.Value) (cty.Value, error) {
		ok, err := realm.In(ctx, h, stringOr(prior.GetAttr("domain"), ""))
		if err != nil {
			return cty.NilVal, fmt.Errorf("%s: %w", h.host, err)
		}
		return withSync(prior, ok), nil
	})
}

// applyRealmJoin leaves the domain on removal only when the state it
// removes says on_remove = "leave"; otherwise it doesn't reach the host.
func applyRealmJoin(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	var resp providers.ApplyResourceChangeResponse
	if req.PlannedState.IsNull() {
		resp.NewState = req.PlannedState
		if req.PriorState.IsNull() || stringOr(req.PriorState.GetAttr("on_remove"), "") != onRemoveLeave {
			return resp
		}
		h, err := dialForApply(ctx, req.PriorState.GetAttr("ssh"))
		if err != nil {
			resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
			return resp
		}
		if err := realm.Leave(ctx, h, stringOr(req.PriorState.GetAttr("domain"), "")); err != nil {
			resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("%s: %w", h.host, err))
		}
		return resp
	}
	if !req.PriorState.IsNull() {
		if err := sameRealm(req.PriorState, req.PlannedState); err != nil {
			return providers.ApplyResourceChangeResponse{NewState: req.PriorState, Diagnostics: tfdiags.Diagnostics{}.Append(err)}
		}
	}
	return applyPathResource(ctx, req, func(ctx context.Context, h *hostConn, planned cty.Value) (cty.Value, error) {
		if _, err := realm.Apply(ctx, h, realmJoinFrom(planned), stringOr(req.Config.GetAttr("password_wo"), "")); err != nil {
			return cty.NilVal, fmt.Errorf("%s: %w", h.host, err)
		}
		return withSync(planned, true), nil
	}, nil)
}
