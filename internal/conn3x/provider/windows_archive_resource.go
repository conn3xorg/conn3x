// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"time"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

const defaultArchiveTimeout = 30 * time.Minute

func winArchiveSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: winExperimental + "A zip file on a Windows host, unpacked into a folder unless its creates path exists. Every entry is checked before anything is written. Removing it leaves the files.",
		Attributes: map[string]*configschema.Attribute{
			"id":          {Type: cty.String, Computed: true},
			"revision":    revisionAttr(),
			"src":         {Type: cty.String, Required: true, Description: "Full path of the zip on the host, such as a windows_download's dest."},
			"dest":        {Type: cty.String, Required: true, Description: "Folder to unpack into, such as C:\\Tools. It's made if it's missing."},
			"creates":     {Type: cty.String, Required: true, Description: "Full path of something the zip creates. While it exists, nothing is unpacked. The entry that is creates is written last."},
			"sha256":      {Type: cty.String, Optional: true, Description: "The zip's SHA-256, as 64 hex characters. When set, a zip with another one is refused before any entry is read."},
			"max_size_mb": {Type: cty.Number, Optional: true, Description: "Most the zip may unpack to, in MiB. Defaults to 4096."},
			"max_entries": {Type: cty.Number, Optional: true, Description: "Most files and folders the zip may hold. Defaults to 100000."},
			"timeout":     {Type: cty.String, Optional: true, Description: "How long to allow. Defaults to \"30m\"."},
			"in_sync":     {Type: cty.Bool, Computed: true, Description: "Whether the creates path existed at the last refresh."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func winArchiveFrom(v cty.Value) windows.Archive {
	a := windows.Archive{Src: stringOr(v.GetAttr("src"), ""), Dest: stringOr(v.GetAttr("dest"), ""), Creates: stringOr(v.GetAttr("creates"), ""), SHA256: stringOr(v.GetAttr("sha256"), "")}
	for name, to := range map[string]*int{"max_size_mb": &a.MaxSizeMB, "max_entries": &a.MaxEntries} {
		if m := v.GetAttr(name); known(m) {
			n, _ := m.AsBigFloat().Int64()
			*to = int(n)
		}
	}
	return a
}

func validateWinArchive(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() || !settled(cfg) {
		return diags
	}
	if t := cfg.GetAttr("timeout"); !t.IsNull() {
		if _, err := durationOr(t, defaultArchiveTimeout); err != nil {
			diags = diags.Append(attrError("timeout", err.Error()))
		}
	}
	if err := winArchiveFrom(cfg).Validate(); err != nil {
		diags = diags.Append(attrError("dest", err.Error()))
	}
	return diags
}

func planWinArchive(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	return planSynced(req, "windows_archive", []string{"dest"}, []string{"src", "creates", "sha256"})
}

func readWinArchive(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	resp := providers.ReadResourceResponse{NewState: req.PriorState}
	if req.PriorState.IsNull() {
		return resp
	}
	h, err := winHost(ctx, req.PriorState.GetAttr("ssh"))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
		return resp
	}
	ok, err := windows.ArchiveInSync(ctx, h.raw(), winArchiveFrom(req.PriorState))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_archive: %w", err))
		return resp
	}
	resp.NewState = withSync(req.PriorState, ok)
	return resp
}

func applyWinArchive(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	var resp providers.ApplyResourceChangeResponse
	if req.PlannedState.IsNull() {
		resp.NewState = req.PlannedState // removing the step leaves the files
		return resp
	}
	fail := func(err error) providers.ApplyResourceChangeResponse {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_archive: %w", err))
		return resp
	}
	a := winArchiveFrom(req.PlannedState)
	if err := a.Validate(); err != nil {
		return fail(err)
	}
	timeout, err := durationOr(req.PlannedState.GetAttr("timeout"), defaultArchiveTimeout)
	if err != nil {
		return fail(err)
	}
	h, err := winHost(ctx, req.PlannedState.GetAttr("ssh"))
	if err != nil {
		return fail(err)
	}
	ok, err := windows.ArchiveInSync(ctx, h.raw(), a)
	if err != nil {
		return fail(err)
	}
	if !ok {
		if err := windows.ApplyArchive(ctx, h.raw(), a, timeout); err != nil {
			return fail(fmt.Errorf("unpacking %s: %w", a.Src, err))
		}
		if ok, err = windows.ArchiveInSync(ctx, h.raw(), a); err != nil {
			return fail(err)
		}
		if !ok {
			return fail(fmt.Errorf("%s was unpacked into %s, but creates %s still doesn't exist", a.Src, a.Dest, a.Creates))
		}
	}
	resp.NewState = withSync(req.PlannedState, true)
	return resp
}
