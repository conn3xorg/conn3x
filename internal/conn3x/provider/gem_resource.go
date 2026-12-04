// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/account"
	"github.com/opentofu/opentofu/internal/conn3x/modules/gem"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

func gemSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: "A Ruby gem, installed with the host's gem command: system-wide, or into one user's home.",
		Attributes: map[string]*configschema.Attribute{
			"id":                {Type: cty.String, Computed: true},
			"revision":          revisionAttr(),
			"name":              {Type: cty.String, Required: true, Description: "Gem name, such as rake, with no version."},
			"version":           {Type: cty.String, Optional: true, Description: "Exact version. With state \"present\", it's installed beside any others; with \"absent\", only it is removed. Without it, any installed version counts."},
			"user_install":      {Type: cty.Bool, Optional: true, Description: "Install into the running user's home, as gem install --user-install does. Default false, which installs system-wide."},
			"user":              {Type: cty.String, Optional: true, Description: "Who runs gem and gets the gem in their home, with user_install = true. Without it, the connecting user."},
			"state":             {Type: cty.String, Optional: true, Computed: true, Description: "\"present\" (default), \"latest\" or \"absent\"."},
			"on_remove":         {Type: cty.String, Optional: true, Computed: true, Description: "What happens on the host when this step is removed: \"forget\" (default) leaves the gem, \"delete\" uninstalls every version of it."},
			"installed_version": {Type: cty.String, Computed: true, Description: "The installed version that answers the step: the pinned one, or the newest. Null when none is installed."},
			"latest_version":    {Type: cty.String, Computed: true, Description: "The gem source's newest version, read when state is \"latest\"."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func desiredGem(v cty.Value) gem.Desired {
	return gem.Desired{
		Name:        v.GetAttr("name").AsString(),
		UserInstall: boolOr(v.GetAttr("user_install")),
		User:        stringOr(v.GetAttr("user"), ""),
		State:       gem.State(stringOr(v.GetAttr("state"), string(gem.Present))),
		Version:     stringOr(v.GetAttr("version"), ""),
	}
}

func validateGem(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() || !settled(cfg) {
		return diags
	}
	diags = diags.Append(validateOnRemove(cfg))
	d := desiredGem(cfg)
	if err := d.Validate(); err != nil {
		diags = diags.Append(attrError("name", err.Error()))
	}
	if d.User != "" {
		if err := (account.UserSpec{Name: d.User}).Validate(); err != nil {
			diags = diags.Append(attrError("user", err.Error()))
		}
	}
	return diags
}

// gemWhere is where a step's gem goes, for its id and its lock.
func gemWhere(d gem.Desired) string {
	if !d.UserInstall {
		return "system"
	}
	return "user:" + d.User
}

func planGem(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	var resp providers.PlanResourceChangeResponse
	if req.ProposedNewState.IsNull() {
		resp.PlannedState = req.ProposedNewState
		return resp
	}
	vals := req.ProposedNewState.AsValueMap()
	if vals["state"].IsNull() {
		vals["state"] = cty.StringVal(string(gem.Present))
	}
	if vals["on_remove"].IsNull() {
		vals["on_remove"] = cty.StringVal(defaultOnRemove)
	}
	planned := cty.ObjectVal(vals)
	if n, ui, u := vals["name"], vals["user_install"], vals["user"]; n.IsKnown() && ui.IsKnown() && u.IsKnown() {
		vals["id"] = planID(req, "gem", gemWhere(desiredGem(planned)), n.AsString())
	} else {
		vals["id"] = cty.UnknownVal(cty.String)
	}
	unknown := func() {
		vals["installed_version"] = cty.UnknownVal(cty.String)
		vals["latest_version"] = cty.UnknownVal(cty.String)
	}
	switch {
	case !planned.IsWhollyKnown():
		unknown()
	case req.PriorState.IsNull():
		unknown()
	default:
		// Refresh already recorded what gem sees; plan a change only when it
		// differs from what is wanted.
		prior := req.PriorState
		var a gem.Actual
		if v := prior.GetAttr("installed_version"); !v.IsNull() {
			a.Versions = []string{v.AsString()}
		}
		a.Candidate = stringOr(prior.GetAttr("latest_version"), "")
		if gem.NeedsChange(desiredGem(planned), a) {
			unknown()
		} else {
			vals["installed_version"] = prior.GetAttr("installed_version")
			vals["latest_version"] = prior.GetAttr("latest_version")
		}
	}
	resp.PlannedState = cty.ObjectVal(vals)
	if !req.PriorState.IsNull() {
		for _, a := range []string{"name", "user_install", "user"} {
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

func gemState(base cty.Value, d gem.Desired, a gem.Actual) cty.Value {
	vals := base.AsValueMap()
	vals["installed_version"] = cty.NullVal(cty.String)
	if v := a.Reported(d); v != "" {
		vals["installed_version"] = cty.StringVal(v)
	}
	vals["latest_version"] = cty.NullVal(cty.String)
	if a.Candidate != "" {
		vals["latest_version"] = cty.StringVal(a.Candidate)
	}
	return cty.ObjectVal(vals)
}

func readGem(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	return readPathResource(ctx, req, func(ctx context.Context, h *hostConn, prior cty.Value) (cty.Value, error) {
		d := desiredGem(prior)
		a, err := gem.Read(ctx, h, d)
		if err != nil {
			return cty.NilVal, fmt.Errorf("reading gem %s: %w", d.Name, err)
		}
		return gemState(prior, d, a), nil
	})
}

func applyGem(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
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
	d := desiredGem(target)
	if req.PlannedState.IsNull() {
		d.State, d.Version = gem.Absent, ""
	}
	// Steps into one gem directory take turns, since a for_each runs them
	// together and two gem installs there at once can trip over each other.
	defer lockHost(h, "gem\x00"+gemWhere(d))()
	if err := gem.Apply(ctx, h, d); err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("gem %s: %w", d.Name, err))
		return resp
	}
	a, err := gem.Read(ctx, h, d)
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("reading back gem %s: %w", d.Name, err))
		return resp
	}
	if gem.NeedsChange(d, a) {
		why := "gem reported success but gem list disagrees"
		if d.State == gem.Absent {
			why = "gem list still shows it: a default gem that ships with Ruby can't be removed, and one in the other gem directory (user_install says which) isn't this step's to remove"
		}
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("gem %s is not %s after applying; %s", d.Name, d.State, why))
		return resp
	}
	if req.PlannedState.IsNull() {
		return resp
	}
	resp.NewState = gemState(req.PlannedState, d, a)
	return resp
}
