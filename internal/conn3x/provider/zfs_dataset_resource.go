// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/storage"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

func zfsDatasetSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: "Experimental. A ZFS file system or volume in a pool that's already there, made with zfs create and kept with the properties it sets. Removing the step leaves the dataset, unless force is set.",
		Attributes: map[string]*configschema.Attribute{
			"id":         {Type: cty.String, Computed: true},
			"revision":   revisionAttr(),
			"name":       {Type: cty.String, Required: true, Description: "The dataset, such as tank/data. Its parent must exist: the step never makes parents or pools."},
			"type":       {Type: cty.String, Optional: true, Description: "\"filesystem\" (default) or \"volume\". A dataset of the other type is refused, never converted."},
			"volsize":    {Type: cty.String, Optional: true, Description: "A volume's size, such as 10G. Required for a volume, and only for one. It grows the volume; a smaller size is refused, since shrinking one destroys data."},
			"properties": {Type: cty.Map(cty.String), Optional: true, Description: "The properties to set, such as { compression = \"lz4\", recordsize = \"1M\" }, user properties with a colon included. Only these are compared. One you take out keeps the value the host has."},
			"force":      {Type: cty.Bool, Optional: true, Description: "Destroy the dataset with zfs destroy when the step is removed. Never one with children, snapshots or bookmarks, or one that's busy."},
			"in_sync":    {Type: cty.Bool, Computed: true, Description: "Whether the dataset exists, of its type and size, with every property in properties set on it."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func datasetFrom(v cty.Value) storage.Dataset {
	return storage.Dataset{
		Name: stringOr(v.GetAttr("name"), ""), Type: stringOr(v.GetAttr("type"), storage.ZFSFilesystem), Volsize: stringOr(v.GetAttr("volsize"), ""),
		Properties: stringMap(v.GetAttr("properties")), Force: boolOr(v.GetAttr("force")),
	}
}

var validateZFSDataset = validateForce("destroys the dataset with zfs destroy when you take the step out of the circuit", func(v cty.Value) error { return datasetFrom(v).Validate() }, "name")

// planZFSDataset never replaces: the removal half of a replacement runs
// with the old state's force, so a new name or host would destroy the old
// dataset as a side effect. It plans an update instead, which
// sameDataset refuses at apply, as a new type is.
func planZFSDataset(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	resp := planSynced(req, "zfs_dataset", []string{"name"}, []string{"type", "volsize", "properties", "force"})
	resp.RequiresReplace = nil
	return resp
}

// sameDataset refuses an update that would make the step a different
// dataset: another name, another host, or another machine on a new port.
func sameDataset(prior, planned cty.Value) error {
	was, now := stringOr(prior.GetAttr("name"), ""), stringOr(planned.GetAttr("name"), "")
	how := "Remove the step and apply, with force = true first if you want the old dataset destroyed, then add a step for the new one"
	if was != now {
		return fmt.Errorf("the step's name changed from %s to %s. Conn3x never renames or replaces a dataset, since replacing one destroys the old one with force. %s", was, now, how)
	}
	wasHost, nowHost := prior.GetAttr("ssh").GetAttr("host"), planned.GetAttr("ssh").GetAttr("host")
	if !wasHost.RawEquals(nowHost) || anotherMachine(prior, planned) {
		return fmt.Errorf("the step for %s now reaches another machine than the one it was applied on. Conn3x never moves a dataset step to another machine, since that replaces it and destroys the old one with force. %s", now, how)
	}
	return nil
}

func readZFSDataset(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	return readPathResource(ctx, req, func(ctx context.Context, h *hostConn, prior cty.Value) (cty.Value, error) {
		d := datasetFrom(prior)
		a, err := storage.ReadDataset(ctx, h, d)
		if err != nil {
			return cty.NilVal, err
		}
		return withSync(prior, d.InSync(a)), nil
	})
}

// applyZFSDataset destroys on removal only when the state it removes has
// force; otherwise it leaves the dataset without reaching the host.
func applyZFSDataset(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	if req.PlannedState.IsNull() {
		resp := providers.ApplyResourceChangeResponse{NewState: req.PlannedState}
		if req.PriorState.IsNull() || !datasetFrom(req.PriorState).Force {
			return resp
		}
		h, err := dialForApply(ctx, req.PriorState.GetAttr("ssh"))
		if err != nil {
			resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
			return resp
		}
		if err := storage.DestroyDataset(ctx, h, datasetFrom(req.PriorState)); err != nil {
			resp.Diagnostics = resp.Diagnostics.Append(err)
		}
		return resp
	}
	if !req.PriorState.IsNull() {
		if err := sameDataset(req.PriorState, req.PlannedState); err != nil {
			return providers.ApplyResourceChangeResponse{NewState: req.PriorState, Diagnostics: tfdiags.Diagnostics{}.Append(err)}
		}
	}
	return applyPathResource(ctx, req, func(ctx context.Context, h *hostConn, planned cty.Value) (cty.Value, error) {
		if err := storage.ApplyDataset(ctx, h, datasetFrom(planned)); err != nil {
			return cty.NilVal, err
		}
		return withSync(planned, true), nil
	}, nil)
}
