// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

var winPagefileSettings = []string{"initial_size", "maximum_size", "system_managed", "automatic_managed", "remove_others"}

func winPagefileSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: winExperimental + "The page file on one drive of a Windows host, and whether Windows manages page files itself. It never restarts the host: restart_needed says the change waits for a restart, and windows_reboot does it.",
		Attributes: map[string]*configschema.Attribute{
			"id":                {Type: cty.String, Computed: true},
			"revision":          revisionAttr(),
			"drive":             {Type: cty.String, Optional: true, Description: "The drive letter that holds the page file, such as \"D\". It must be a fixed disk. Leave it unset only to set automatic_managed by itself."},
			"initial_size":      {Type: cty.Number, Optional: true, Description: "The page file's initial size in MB. Set it with maximum_size, or set system_managed."},
			"maximum_size":      {Type: cty.Number, Optional: true, Description: "The page file's maximum size in MB, at least initial_size."},
			"system_managed":    {Type: cty.Bool, Optional: true, Description: "A system-managed size on this drive, in place of initial_size and maximum_size."},
			"automatic_managed": {Type: cty.Bool, Optional: true, Description: "Whether Windows manages every page file itself. A step with a drive turns it off, and refuses true. Without a drive, true turns it back on."},
			"remove_others":     {Type: cty.Bool, Optional: true, Description: "Delete the page file settings on every other drive. Off by default; the plan names each one it would delete."},
			"restart_needed":    {Type: cty.Bool, Computed: true, Description: "Whether the step changed the settings at its last change. They take effect at the next restart, which the step never does: use windows_reboot."},
			"in_sync":           {Type: cty.Bool, Computed: true, Description: "Whether the settings matched at the last refresh."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func winPagefileFrom(v cty.Value) windows.Pagefile {
	p := windows.Pagefile{Drive: stringOr(v.GetAttr("drive"), ""), SystemManaged: boolOr(v.GetAttr("system_managed")), RemoveOthers: boolOr(v.GetAttr("remove_others"))}
	for attr, dst := range map[string]**int64{"initial_size": &p.InitialSize, "maximum_size": &p.MaximumSize} {
		if n := v.GetAttr(attr); known(n) {
			i, _ := n.AsBigFloat().Int64()
			*dst = &i
		}
	}
	if b := v.GetAttr("automatic_managed"); known(b) {
		x := b.True()
		p.AutomaticManaged = &x
	}
	return p
}

func validateWinPagefile(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() {
		return diags
	}
	for _, a := range append([]string{"drive"}, winPagefileSettings...) {
		if !cfg.GetAttr(a).IsWhollyKnown() {
			return diags
		}
	}
	if err := winPagefileFrom(cfg).Validate(); err != nil {
		diags = diags.Append(attrError("drive", err.Error()))
	}
	return diags
}

// planWinPagefile keeps restart_needed until the next change.
func planWinPagefile(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	resp := planSyncedFold(req, "windows_pagefile", []string{"drive"}, winPagefileSettings)
	if resp.PlannedState.IsNull() {
		return resp
	}
	vals := resp.PlannedState.AsValueMap()
	if vals["in_sync"].IsKnown() {
		vals["restart_needed"] = req.PriorState.GetAttr("restart_needed")
	} else {
		vals["restart_needed"] = cty.UnknownVal(cty.Bool)
	}
	resp.PlannedState = cty.ObjectVal(vals)
	return resp
}

func readWinPagefile(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	resp := providers.ReadResourceResponse{NewState: req.PriorState}
	if req.PriorState.IsNull() {
		return resp
	}
	h, err := winHost(ctx, req.PriorState.GetAttr("ssh"))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
		return resp
	}
	p := winPagefileFrom(req.PriorState)
	a, err := windows.ReadPagefile(ctx, h.raw(), p.Drive)
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_pagefile: %w", err))
		return resp
	}
	// A refusal reads as out of sync; apply then says why.
	c, err := p.Plan(a)
	if err == nil && len(c.Remove) > 0 {
		resp.Diagnostics = resp.Diagnostics.Append(tfdiags.SimpleWarning(fmt.Sprintf(
			"windows_pagefile on %s: remove_others is set, so apply deletes the page file settings %s", h.host, strings.Join(c.Remove, ", "))))
	}
	resp.NewState = withSync(req.PriorState, err == nil && c.None())
	return resp
}

func applyWinPagefile(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	var resp providers.ApplyResourceChangeResponse
	// Removing the step leaves the page files as they are: there's no
	// setting to go back to that's safe on every host.
	if req.PlannedState.IsNull() {
		resp.NewState = req.PlannedState
		return resp
	}
	fail := func(err error) providers.ApplyResourceChangeResponse {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_pagefile: %w", err))
		return resp
	}
	p := winPagefileFrom(req.PlannedState)
	if err := p.Validate(); err != nil {
		return fail(err)
	}
	h, err := winHost(ctx, req.PlannedState.GetAttr("ssh"))
	if err != nil {
		return fail(err)
	}
	changed, err := windows.ApplyPagefile(ctx, h.raw(), p)
	if err != nil {
		return fail(err)
	}
	restart := changed
	if !req.PriorState.IsNull() && !changed {
		restart = boolOr(req.PriorState.GetAttr("restart_needed"))
	}
	vals := withSync(req.PlannedState, true).AsValueMap()
	vals["restart_needed"] = cty.BoolVal(restart)
	resp.NewState = cty.ObjectVal(vals)
	return resp
}
