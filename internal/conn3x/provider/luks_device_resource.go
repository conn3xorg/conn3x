// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/storage"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

// luksDeviceSchema is a LUKS-encrypted device. passphrase_wo is write-only
// and nothing records it, not even an HMAC: the step never changes a key
// slot, so a new passphrase alone has nothing to do.
func luksDeviceSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: "Experimental. A LUKS-encrypted block device, formatted with cryptsetup if it holds nothing, and opened or closed under a /dev/mapper name. It never erases a LUKS header or changes a key slot.",
		Attributes: map[string]*configschema.Attribute{
			"id":            {Type: cty.String, Computed: true},
			"revision":      revisionAttr(),
			"device":        {Type: cty.String, Required: true, Description: "The block device, such as /dev/sdb or /dev/disk/by-id/...."},
			"name":          {Type: cty.String, Required: true, Description: "The name it opens as: /dev/mapper/<name>."},
			"state":         {Type: cty.String, Optional: true, Description: "\"present\" (default) formats it, \"opened\" also opens it, \"closed\" also closes it and wants it open under no name. Each formats a device that isn't LUKS yet."},
			"key_file":      {Type: cty.String, Optional: true, Description: "A file on the host holding the key, such as /root/luks/data.key. Set this or passphrase_wo."},
			"passphrase_wo": {Type: cty.String, Optional: true, WriteOnly: true, Sensitive: true, Description: "The passphrase. Set this or key_file. Never stored in state, and it reaches the host only on cryptsetup's stdin."},
			"force":         {Type: cty.Bool, Optional: true, Description: "Format a device that holds a file system, a partition table or a LUKS header with no key slot, erasing it. Never one that's mounted or in use, or one where it or a partition on it has a working LUKS header or a LUKS signature cryptsetup can't read."},
			"crypttab":      {Type: cty.Bool, Optional: true, Description: "true keeps a line in /etc/crypttab that opens it at boot, by its LUKS UUID, keeping the options an existing line for it has; false keeps none for name on this device. Unset leaves the file alone."},
			"in_sync":       {Type: cty.Bool, Computed: true, Description: "Whether the device is LUKS with a key slot in use, open or closed as state says, with its /etc/crypttab line."},
			"uuid":          {Type: cty.String, Computed: true, Description: "The LUKS header's UUID, as the last read found it. Removing the step finds its /etc/crypttab lines by it when the device is gone."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

// luksFrom reads a LUKS from config, a plan or state. Only config holds
// passphrase_wo.
func luksFrom(v cty.Value) storage.LUKS {
	l := storage.LUKS{
		Device: stringOr(v.GetAttr("device"), ""), Name: stringOr(v.GetAttr("name"), ""), State: stringOr(v.GetAttr("state"), storage.LUKSPresent),
		KeyFile: stringOr(v.GetAttr("key_file"), ""), Passphrase: stringOr(v.GetAttr("passphrase_wo"), ""), Force: boolOr(v.GetAttr("force")),
	}
	if c := v.GetAttr("crypttab"); known(c) {
		b := c.True()
		l.Crypttab = &b
	}
	if u := v.GetAttr("uuid"); known(u) {
		l.KnownUUID = u.AsString()
	}
	return l
}

var luksForce = validateForce("formats the device over a file system, a partition table or a LUKS header with no key slot, erasing it", func(v cty.Value) error { return luksFrom(v).Validate() }, "device")

func validateLUKSDevice(cfg cty.Value) tfdiags.Diagnostics {
	diags := luksForce(cfg)
	if cfg.IsNull() || !settled(cfg) {
		return diags
	}
	kf, pw := cfg.GetAttr("key_file"), cfg.GetAttr("passphrase_wo")
	switch {
	case kf.IsNull() && pw.IsNull():
		diags = diags.Append(attrError("key_file", "set key_file or passphrase_wo"))
	case !pw.IsNull() && pw.AsString() == "":
		diags = diags.Append(attrError("passphrase_wo", "passphrase_wo must not be empty"))
	case !kf.IsNull() && kf.AsString() == "":
		diags = diags.Append(attrError("key_file", "key_file must not be empty"))
	}
	return diags
}

func planLUKSDevice(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	resp := planSynced(req, "luks_device", []string{"device", "name"}, []string{"state", "key_file", "force", "crypttab"})
	if p := resp.PlannedState; !p.IsNull() {
		vals := p.AsValueMap()
		vals["passphrase_wo"] = cty.NullVal(cty.String)
		// An apply that runs may format the device, so the UUID it ends
		// with isn't known until then; one that doesn't keeps the last.
		if s := vals["in_sync"]; !s.IsKnown() || req.PriorState.IsNull() {
			vals["uuid"] = cty.UnknownVal(cty.String)
		} else {
			vals["uuid"] = req.PriorState.GetAttr("uuid")
		}
		resp.PlannedState = cty.ObjectVal(vals)
	}
	return resp
}

func readLUKSDevice(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	return readPathResource(ctx, req, func(ctx context.Context, h *hostConn, prior cty.Value) (cty.Value, error) {
		l := luksFrom(prior)
		a, err := storage.ReadLUKS(ctx, h, l)
		if err != nil {
			return cty.NilVal, err
		}
		return withUUID(withSync(prior, l.InSync(a)), a), nil
	})
}

// withUUID records the header's UUID when the read found one, and keeps
// the last one when it didn't, as when the disk is gone.
func withUUID(v cty.Value, a storage.LUKSActual) cty.Value {
	vals := v.AsValueMap()
	if a.UUID != "" {
		vals["uuid"] = cty.StringVal(a.UUID)
	} else if !vals["uuid"].IsKnown() {
		vals["uuid"] = cty.NullVal(cty.String)
	}
	return cty.ObjectVal(vals)
}

// applyLUKSDevice takes the passphrase from config. Removing the step
// closes the device and leaves its header; there's no on_remove, since
// nothing it does on removal destroys data.
func applyLUKSDevice(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	if req.PlannedState.IsNull() {
		resp := providers.ApplyResourceChangeResponse{NewState: req.PlannedState}
		if req.PriorState.IsNull() {
			return resp
		}
		h, err := dialForApply(ctx, req.PriorState.GetAttr("ssh"))
		if err != nil {
			resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
			return resp
		}
		if err := storage.RemoveLUKS(ctx, h, luksFrom(req.PriorState)); err != nil {
			resp.Diagnostics = resp.Diagnostics.Append(err)
		}
		return resp
	}
	return applyPathResource(ctx, req, func(ctx context.Context, h *hostConn, planned cty.Value) (cty.Value, error) {
		l := luksFrom(planned)
		if !req.Config.IsNull() {
			l.Passphrase = stringOr(req.Config.GetAttr("passphrase_wo"), "")
		}
		a, err := storage.ApplyLUKS(ctx, h, l)
		if err != nil {
			return cty.NilVal, err
		}
		return withUUID(withSync(planned, true), a), nil
	}, nil)
}
