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

func winHotfixSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: winExperimental + "A Windows update from an .msu file, found by its KB number and installed with DISM. It never reboots: reboot_required says whether Windows wants one, and windows_reboot with only_if_pending does it.",
		Attributes: map[string]*configschema.Attribute{
			"id":              {Type: cty.String, Computed: true},
			"revision":        revisionAttr(),
			"kb":              {Type: cty.String, Required: true, Description: "The update's KB number, such as KB5034439. The .msu has to be for this KB."},
			"state":           {Type: cty.String, Optional: true, Description: "\"present\" (default) or \"absent\"."},
			"source":          {Type: cty.String, Optional: true, Description: "Path of the .msu already on the host. Set this or url."},
			"url":             {Type: cty.String, Optional: true, Description: "http or https address the host downloads the .msu from. Set this or source."},
			"sha256":          {Type: cty.String, Optional: true, Description: "SHA-256 of the .msu. Required with source or url: nothing is expanded or installed unless the file matches."},
			"allow_http":      {Type: cty.Bool, Optional: true, Description: "Let url be, or redirect to, plain http. sha256 still has to match. Off by default."},
			"max_size_mb":     {Type: cty.Number, Optional: true, Description: "Largest download, in MiB. Defaults to 2048."},
			"timeout":         {Type: cty.String, Optional: true, Description: "How long to allow. Defaults to \"30m\"."},
			"reboot_required": {Type: cty.Bool, Computed: true, Description: "Whether DISM asked for a reboot (3010) at the last change."},
			"packages":        {Type: cty.List(cty.String), Computed: true, Description: "The DISM packages the .msu carried that weren't installed before it, from the install, such as Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.2227.1.6 for a cumulative update. While all of them are installed, so is the update, and state = \"absent\" removes them."},
			"in_sync":         {Type: cty.Bool, Computed: true, Description: "Whether the update matched state at the last refresh."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func winHotfixFrom(v cty.Value) windows.Hotfix {
	h := windows.Hotfix{
		KB: stringOr(v.GetAttr("kb"), ""), Absent: isAbsent(v),
		Source: stringOr(v.GetAttr("source"), ""), URL: stringOr(v.GetAttr("url"), ""), SHA256: stringOr(v.GetAttr("sha256"), ""),
	}
	if a := v.GetAttr("allow_http"); known(a) {
		h.AllowHTTP = a.True()
	}
	if m := v.GetAttr("max_size_mb"); known(m) {
		n, _ := m.AsBigFloat().Int64()
		h.MaxSizeMB = int(min(max(n, -1), 1<<21))
	}
	return h
}

func validateWinHotfix(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() {
		return diags
	}
	diags = diags.Append(validateState(cfg, "source", "url", "sha256", "allow_http", "max_size_mb"))
	if t := cfg.GetAttr("timeout"); t.IsKnown() {
		if _, err := durationOr(t, defaultPackageTimeout); err != nil {
			diags = diags.Append(attrError("timeout", err.Error()))
		}
	}
	if !settled(cfg) {
		return diags
	}
	if err := winHotfixFrom(cfg).Validate(); err != nil {
		diags = diags.Append(attrError("kb", err.Error()))
	}
	return diags
}

func planWinHotfix(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	resp := planRebootFlag(req, planSyncedFold(req, "windows_hotfix", []string{"kb"}, []string{"state", "source", "url", "sha256"}))
	if resp.PlannedState.IsNull() {
		return resp
	}
	// An install says which packages it carried; anything else keeps them.
	vals := resp.PlannedState.AsValueMap()
	vals["packages"] = cty.NullVal(cty.List(cty.String))
	if !req.PriorState.IsNull() {
		vals["packages"] = req.PriorState.GetAttr("packages")
	}
	if !vals["in_sync"].IsKnown() && !isAbsent(resp.PlannedState) {
		vals["packages"] = cty.UnknownVal(cty.List(cty.String))
	}
	resp.PlannedState = cty.ObjectVal(vals)
	return resp
}

// hotfixIDs is the packages state remembers.
func hotfixIDs(v cty.Value) []string {
	if v.IsNull() {
		return nil
	}
	return stringList(v.GetAttr("packages"))
}

func readWinHotfix(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	resp := providers.ReadResourceResponse{NewState: req.PriorState}
	if req.PriorState.IsNull() {
		return resp
	}
	h, err := winHost(ctx, req.PriorState.GetAttr("ssh"))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
		return resp
	}
	hf := winHotfixFrom(req.PriorState)
	s, err := windows.ReadHotfix(ctx, h.raw(), hf.KB, hotfixIDs(req.PriorState))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_hotfix: %w", err))
		return resp
	}
	resp.NewState = withSync(req.PriorState, s.In(hf.Absent) != hf.Absent)
	return resp
}

func applyWinHotfix(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	var resp providers.ApplyResourceChangeResponse
	if req.PlannedState.IsNull() {
		resp.NewState = req.PlannedState // removing the step leaves the update installed
		return resp
	}
	fail := func(err error) providers.ApplyResourceChangeResponse {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_hotfix: %w", err))
		return resp
	}
	hf := winHotfixFrom(req.PlannedState)
	if err := hf.Validate(); err != nil {
		return fail(err)
	}
	timeout, err := durationOr(req.PlannedState.GetAttr("timeout"), defaultPackageTimeout)
	if err != nil {
		return fail(err)
	}
	h, err := winHost(ctx, req.PlannedState.GetAttr("ssh"))
	if err != nil {
		return fail(err)
	}
	// Windows services one package at a time, MSI or update.
	defer lockHost(h, "windows_package")()
	ids := hotfixIDs(req.PriorState)
	s, err := windows.ReadHotfix(ctx, h.raw(), hf.KB, ids)
	if err != nil {
		return fail(err)
	}
	restart, installed := false, false
	if s.In(hf.Absent) == hf.Absent {
		var carried []string
		if restart, carried, err = windows.ApplyHotfix(ctx, h.raw(), hf, ids, timeout); err != nil {
			return fail(fmt.Errorf("%s: %w", hf.KB, err))
		}
		if !hf.Absent {
			ids, installed = carried, true
		}
		if s, err = windows.ReadHotfix(ctx, h.raw(), hf.KB, ids); err != nil {
			return fail(err)
		}
		// A removal waiting for the reboot is done; the reboot is recorded.
		restart = restart || hf.Absent && s.Removing
		if s.In(hf.Absent) == hf.Absent {
			if hf.Absent {
				return fail(fmt.Errorf("%s is still installed after DISM removed it", hf.KB))
			}
			return fail(fmt.Errorf("DISM succeeded, but %s isn't listed as installed; check kb against the .msu", hf.KB))
		}
	}
	vals := withSync(req.PlannedState, true).AsValueMap()
	vals["reboot_required"] = cty.BoolVal(restart)
	// What the install carried; otherwise what the plan kept, made known.
	switch {
	case installed:
		vals["packages"] = stringListVal(ids)
	case !vals["packages"].IsKnown() && !req.PriorState.IsNull() && !req.PriorState.GetAttr("packages").IsNull():
		vals["packages"] = req.PriorState.GetAttr("packages")
	case !vals["packages"].IsKnown():
		vals["packages"] = cty.NullVal(cty.List(cty.String))
	}
	resp.NewState = cty.ObjectVal(vals)
	return resp
}
