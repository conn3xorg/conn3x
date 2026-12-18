// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/kernelargs"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

func kernelArgsSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: "Experimental. Kernel boot arguments the step owns, set in every boot entry with grubby on the Red Hat family and in GRUB_CMDLINE_LINUX on Debian and Ubuntu. Arguments it doesn't name are left alone.",
		Attributes: map[string]*configschema.Attribute{
			"id":              {Type: cty.String, Computed: true},
			"revision":        revisionAttr(),
			"args":            {Type: cty.Map(cty.String), Optional: true, Description: "Arguments to set, by name: \"\" for a bare flag such as quiet. Any other value of a name here is replaced, and the kernel takes - and _ in a name alike. Values may hold letters, digits and _ . , : / = + @ % ~ -. root and BOOT_IMAGE are the bootloader's."},
			"remove":          {Type: cty.List(cty.String), Optional: true, Description: "Names of arguments to take out, with whatever value they have."},
			"on_remove":       {Type: cty.String, Optional: true, Computed: true, Description: "\"forget\" (default) leaves the arguments, \"delete\" takes those in args out when this step is removed."},
			"in_sync":         {Type: cty.Bool, Computed: true, Description: "Whether what the next boot and later kernels take has args and none of remove: on the Red Hat family every boot entry, /etc/kernel/cmdline and a set GRUB_CMDLINE_LINUX; on Debian and Ubuntu GRUB_CMDLINE_LINUX, GRUB_CMDLINE_LINUX_DEFAULT without any of their names, and each linux line of /boot/grub/grub.cfg, where a recovery entry may keep a removed name. A line with a bare -- is never in sync."},
			"reboot_required": {Type: cty.Bool, Computed: true, Description: "Whether the running kernel, by /proc/cmdline, lacks args or has one of remove: true until the host reboots into the new arguments."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func kernelArgsFrom(v cty.Value) kernelargs.Spec {
	s := kernelargs.Spec{Args: stringMap(v.GetAttr("args"))}
	if r := v.GetAttr("remove"); known(r) {
		for _, e := range r.AsValueSlice() {
			if !e.IsNull() {
				s.Remove = append(s.Remove, e.AsString())
			}
		}
	}
	return s
}

func validateKernelArgs(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() || !settled(cfg) {
		return diags
	}
	diags = diags.Append(validateOnRemove(cfg))
	for _, a := range []string{"args", "remove"} {
		if v := cfg.GetAttr(a); !v.IsNull() {
			for it := v.ElementIterator(); it.Next(); {
				if k, e := it.Element(); e.IsNull() {
					return diags.Append(attrError(a, fmt.Sprintf("%s holds a null at %s: use \"\" for a bare flag, or leave the argument out", a, k.GoString())))
				}
			}
		}
	}
	if err := kernelArgsFrom(cfg).Validate(); err != nil {
		diags = diags.Append(attrError("args", err.Error()))
	}
	return diags
}

func planKernelArgs(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	resp := planSynced(req, "kernel_args", nil, []string{"args", "remove"})
	if p := resp.PlannedState; !p.IsNull() {
		vals := p.AsValueMap()
		if !p.GetAttr("in_sync").IsKnown() || vals["reboot_required"].IsNull() {
			vals["reboot_required"] = cty.UnknownVal(cty.Bool)
		}
		resp.PlannedState = cty.ObjectVal(vals)
	}
	return resp
}

func withKernelArgs(v cty.Value, h kernelargs.Host, s kernelargs.Spec) cty.Value {
	vals := v.AsValueMap()
	vals["in_sync"] = cty.BoolVal(h.InSync(s))
	vals["reboot_required"] = cty.BoolVal(h.RebootRequired(s))
	return cty.ObjectVal(vals)
}

// kernelArgsError names the host, which an unsupported one needs most.
func kernelArgsError(h *hostConn, err error) error {
	var ue *kernelargs.UnsupportedError
	if errors.As(err, &ue) {
		return fmt.Errorf("%s can't take kernel_args: %w", h.host, err)
	}
	return fmt.Errorf("%s: kernel_args: %w", h.host, err)
}

func readKernelArgs(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	return readPathResource(ctx, req, func(ctx context.Context, h *hostConn, prior cty.Value) (cty.Value, error) {
		host, err := kernelargs.Read(ctx, h)
		if err != nil {
			return cty.NilVal, kernelArgsError(h, err)
		}
		return withKernelArgs(prior, host, kernelArgsFrom(prior)), nil
	})
}

func applyKernelArgs(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	return applyPathResource(ctx, req,
		func(ctx context.Context, h *hostConn, planned cty.Value) (cty.Value, error) {
			s := kernelArgsFrom(planned)
			host, err := kernelargs.Apply(ctx, h, s)
			if err != nil {
				return cty.NilVal, kernelArgsError(h, err)
			}
			return withKernelArgs(planned, host, s), nil
		},
		func(ctx context.Context, h *hostConn, prior cty.Value) error {
			var s kernelargs.Spec
			for n := range kernelArgsFrom(prior).Args {
				s.Remove = append(s.Remove, n)
			}
			slices.Sort(s.Remove)
			if len(s.Remove) == 0 {
				return nil
			}
			if _, err := kernelargs.Apply(ctx, h, s); err != nil {
				return kernelArgsError(h, err)
			}
			return nil
		})
}
