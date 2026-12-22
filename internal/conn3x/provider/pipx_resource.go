// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/modules/account"
	"github.com/opentofu/opentofu/internal/conn3x/modules/pip"
	"github.com/opentofu/opentofu/internal/conn3x/modules/pipx"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

func pipxSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: "Experimental. A Python command-line tool, installed with pipx into its own virtual environment in one user's home.",
		Attributes: map[string]*configschema.Attribute{
			"id":                {Type: cty.String, Computed: true},
			"revision":          revisionAttr(),
			"name":              {Type: cty.String, Required: true, Description: "Package name, such as black, with no version or extras."},
			"version":           {Type: cty.String, Optional: true, Description: "Exact version to pin, with state \"present\". Without it, any installed version is accepted."},
			"state":             {Type: cty.String, Optional: true, Computed: true, Description: "\"present\" (default), \"latest\" or \"absent\"."},
			"user":              {Type: cty.String, Optional: true, Description: "Whose pipx installs the tool, in their home. Without it, the connecting user."},
			"on_remove":         {Type: cty.String, Optional: true, Computed: true, Description: "What happens on the host when this step is removed: \"forget\" (default) leaves the tool, \"delete\" uninstalls it."},
			"installed_version": {Type: cty.String, Computed: true, Description: "Version pipx has installed, or null when it isn't there."},
			"latest_version":    {Type: cty.String, Computed: true, Description: "What an upgrade would install, read when state is \"latest\"."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func desiredPipx(v cty.Value) pipx.Desired {
	return pipx.Desired{
		Name:    v.GetAttr("name").AsString(),
		User:    stringOr(v.GetAttr("user"), ""),
		State:   pipx.State(stringOr(v.GetAttr("state"), string(pipx.Present))),
		Version: stringOr(v.GetAttr("version"), ""),
	}
}

func validatePipx(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() || !settled(cfg) {
		return diags
	}
	diags = diags.Append(validateOnRemove(cfg))
	d := desiredPipx(cfg)
	if err := d.Validate(); err != nil {
		attr := "name"
		var ve *pip.ValidationError
		if errors.As(err, &ve) {
			attr = ve.Attribute
		}
		diags = diags.Append(attrError(attr, err.Error()))
	}
	if d.User != "" {
		if err := (account.UserSpec{Name: d.User}).Validate(); err != nil {
			diags = diags.Append(attrError("user", err.Error()))
		}
	}
	return diags
}

func planPipx(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	var resp providers.PlanResourceChangeResponse
	if req.ProposedNewState.IsNull() {
		resp.PlannedState = req.ProposedNewState
		return resp
	}
	vals := req.ProposedNewState.AsValueMap()
	// Read from config: once applied, the proposed state carries the prior
	// value, so leaving state out would keep latest.
	if req.Config.GetAttr("state").IsNull() {
		vals["state"] = cty.StringVal(string(pipx.Present))
	}
	if vals["on_remove"].IsNull() {
		vals["on_remove"] = cty.StringVal(defaultOnRemove)
	}
	if n, u := vals["name"], vals["user"]; n.IsKnown() && u.IsKnown() {
		vals["id"] = planID(req, "pipx", stringOr(u, ""), n.AsString())
	} else {
		vals["id"] = cty.UnknownVal(cty.String)
	}
	planned := cty.ObjectVal(vals)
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
		// Refresh already recorded what pipx has; plan a change only when it
		// differs from what is wanted.
		prior := req.PriorState
		a := pipx.Actual{
			Installed: !prior.GetAttr("installed_version").IsNull(),
			Version:   stringOr(prior.GetAttr("installed_version"), ""),
			Candidate: stringOr(prior.GetAttr("latest_version"), ""),
		}
		// A step that just turned to latest has no newest version read yet,
		// since refresh read it as the old state.
		d := desiredPipx(planned)
		if pipx.NeedsChange(d, a) || (d.State == pipx.Latest && a.Candidate == "") {
			unknown()
		} else {
			vals["installed_version"] = prior.GetAttr("installed_version")
			vals["latest_version"] = prior.GetAttr("latest_version")
			// Only latest reads the newest version; any other state records none.
			if d.State != pipx.Latest {
				vals["latest_version"] = cty.NullVal(cty.String)
			}
		}
	}
	resp.PlannedState = cty.ObjectVal(vals)
	if !req.PriorState.IsNull() {
		for _, a := range []string{"name", "user"} {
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

func pipxState(base cty.Value, a pipx.Actual) cty.Value {
	vals := base.AsValueMap()
	vals["installed_version"] = cty.NullVal(cty.String)
	if a.Installed {
		vals["installed_version"] = cty.StringVal(a.Version)
	}
	vals["latest_version"] = cty.NullVal(cty.String)
	if a.Candidate != "" {
		vals["latest_version"] = cty.StringVal(a.Candidate)
	}
	return cty.ObjectVal(vals)
}

func readPipx(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	return readPathResource(ctx, req, func(ctx context.Context, h *hostConn, prior cty.Value) (cty.Value, error) {
		d := desiredPipx(prior)
		a, err := pipx.Read(ctx, h, d)
		if err != nil {
			return cty.NilVal, fmt.Errorf("reading pipx package %s: %w", d.Name, err)
		}
		return pipxState(prior, a), nil
	})
}

func applyPipx(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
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
	d := desiredPipx(target)
	if req.PlannedState.IsNull() {
		d.State, d.Version = pipx.Absent, ""
	}
	// One user's pipx steps take turns: they share its venvs and shared
	// pip, and a for_each runs them together.
	key, err := pipxLockKey(ctx, h, d)
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("pipx package %s: %w", d.Name, err))
		return resp
	}
	defer lockHost(h, key)()
	if err := pipx.Apply(ctx, h, d); err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("pipx package %s: %w", d.Name, err))
		return resp
	}
	if req.PlannedState.IsNull() {
		return resp
	}
	a, err := pipx.Read(ctx, h, d)
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("reading back pipx package %s: %w", d.Name, err))
		return resp
	}
	if pipx.NeedsChange(d, a) {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("pipx package %s is not %s after applying; pipx reported success but pipx list disagrees", d.Name, d.State))
		return resp
	}
	resp.NewState = pipxState(req.PlannedState, a)
	return resp
}

// pipxLockKey names the pipx a step works on by its resolved owner, so an
// unset user and the login's own name take the same lock.
func pipxLockKey(ctx context.Context, r modules.Runner, d pipx.Desired) (string, error) {
	owner, err := pipx.Owner(ctx, r, d)
	return "pipx\x00" + owner, err
}
