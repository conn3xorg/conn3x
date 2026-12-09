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

func winVolumeSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: winExperimental + "A Windows data disk brought online, initialized as GPT, given one partition that fills it, and formatted. It never formats a volume that has a file system, and refuses the system and boot disks, the page file's disk, and any disk holding a partition the step didn't make.",
		Attributes: map[string]*configschema.Attribute{
			"id":                   {Type: cty.String, Computed: true},
			"revision":             revisionAttr(),
			"disk_number":          {Type: cty.Number, Optional: true, Description: "The disk's number, as Get-Disk shows it. Set this or disk_unique_id. Numbers can change when disks are added or the host reboots; disk_unique_id can't."},
			"disk_unique_id":       {Type: cty.String, Optional: true, Description: "The disk's UniqueId, as Get-Disk shows it. Set this or disk_number."},
			"drive_letter":         {Type: cty.String, Required: true, Description: "The volume's drive letter, from D to Z, such as \"D\"."},
			"file_system":          {Type: cty.String, Optional: true, Description: "NTFS, the default, or ReFS."},
			"label":                {Type: cty.String, Optional: true, Description: "The volume's label, 32 characters at most. Unset leaves it as it is."},
			"allocation_unit_size": {Type: cty.Number, Optional: true, Description: "The cluster size in bytes, used only when the volume is formatted: a power of two from 512 to 2097152 for NTFS, 4096 or 65536 for ReFS. Unset uses the file system's default."},
			"disk_id":              {Type: cty.String, Computed: true, Description: "The unique ID of the disk the step formatted or adopted."},
			"partition_id":         {Type: cty.String, Computed: true, Description: "The GUID of the partition the step made or adopted. Only it may be given a new drive letter."},
			"in_sync":              {Type: cty.Bool, Computed: true, Description: "Whether the disk was online with the one partition, letter and label at the last refresh."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func winVolumeFrom(v cty.Value) windows.Volume {
	vol := windows.Volume{
		DiskUniqueID: stringOr(v.GetAttr("disk_unique_id"), ""),
		DriveLetter:  stringOr(v.GetAttr("drive_letter"), ""),
		FileSystem:   stringOr(v.GetAttr("file_system"), "NTFS"),
	}
	if n := v.GetAttr("disk_number"); known(n) {
		i, _ := n.AsBigFloat().Int64()
		vol.DiskNumber = &i
	}
	if l := v.GetAttr("label"); known(l) {
		s := l.AsString()
		vol.Label = &s
	}
	if n := v.GetAttr("allocation_unit_size"); known(n) {
		vol.AllocationUnitSize, _ = n.AsBigFloat().Int64()
	}
	return vol
}

func validateWinVolume(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() {
		return diags
	}
	for _, a := range []string{"disk_number", "disk_unique_id", "drive_letter", "file_system", "label", "allocation_unit_size"} {
		if !cfg.GetAttr(a).IsWhollyKnown() {
			return diags
		}
	}
	if err := winVolumeFrom(cfg).Validate(); err != nil {
		diags = diags.Append(attrError("drive_letter", err.Error()))
	}
	return diags
}

// planWinVolume replaces the step when it names another disk. The disk and
// disk is unknown until a step's first apply, and the partition until each
// apply, which may make it again on a disk someone emptied.
func planWinVolume(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	resp := planSyncedFold(req, "windows_volume", []string{"disk_number", "disk_unique_id"}, []string{"drive_letter", "file_system", "label", "allocation_unit_size"})
	if p := resp.PlannedState; !p.IsNull() && !p.GetAttr("in_sync").IsKnown() {
		vals := p.AsValueMap()
		vals["partition_id"] = cty.UnknownVal(cty.String)
		if req.PriorState.IsNull() || len(resp.RequiresReplace) > 0 || vals["disk_id"].IsNull() {
			vals["disk_id"] = cty.UnknownVal(cty.String)
		}
		resp.PlannedState = cty.ObjectVal(vals)
	}
	return resp
}

func readWinVolume(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	resp := providers.ReadResourceResponse{NewState: req.PriorState}
	if req.PriorState.IsNull() {
		return resp
	}
	h, err := winHost(ctx, req.PriorState.GetAttr("ssh"))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
		return resp
	}
	v := winVolumeFrom(req.PriorState)
	a, err := windows.ReadVolume(ctx, h.raw(), v)
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_volume: %w", err))
		return resp
	}
	disk, part := stringOr(req.PriorState.GetAttr("disk_id"), ""), stringOr(req.PriorState.GetAttr("partition_id"), "")
	// A refusal reads as out of sync; apply then says why.
	c, err := v.Plan(a, disk, part)
	vals := withSync(req.PriorState, err == nil && c.None()).AsValueMap()
	// Import: a partition that already is what the step describes is adopted.
	if part == "" && err == nil && c.Partition != nil {
		vals["disk_id"], vals["partition_id"] = cty.StringVal(a.Disk.UniqueID), cty.StringVal(c.Partition.GUID)
	}
	resp.NewState = cty.ObjectVal(vals)
	return resp
}

func applyWinVolume(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	var resp providers.ApplyResourceChangeResponse
	// Removing the step leaves the disk as it is: erasing a volume is never
	// something a removed step should do.
	if req.PlannedState.IsNull() {
		resp.NewState = req.PlannedState
		return resp
	}
	fail := func(err error) providers.ApplyResourceChangeResponse {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_volume: %w", err))
		return resp
	}
	h, err := winHost(ctx, req.PlannedState.GetAttr("ssh"))
	if err != nil {
		return fail(err)
	}
	var disk, part string
	if !req.PriorState.IsNull() {
		disk, part = stringOr(req.PriorState.GetAttr("disk_id"), ""), stringOr(req.PriorState.GetAttr("partition_id"), "")
	}
	a, p, err := windows.ApplyVolume(ctx, h.raw(), winVolumeFrom(req.PlannedState), disk, part)
	if err != nil {
		return fail(err)
	}
	vals := withSync(req.PlannedState, true).AsValueMap()
	vals["disk_id"], vals["partition_id"] = cty.StringVal(a.Disk.UniqueID), cty.StringVal(p.GUID)
	resp.NewState = cty.ObjectVal(vals)
	return resp
}

// hasWinVolume: the disk already holds the one partition the step
// describes, so there's something to adopt.
func hasWinVolume(ctx context.Context, h *hostConn, v cty.Value) (bool, error) {
	vol := winVolumeFrom(v)
	a, err := windows.ReadVolume(ctx, h.raw(), vol)
	if err != nil {
		return false, err
	}
	c, err := vol.Plan(a, "", "")
	return err == nil && c.Partition != nil, nil
}
