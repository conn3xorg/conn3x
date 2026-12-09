// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

const onRemoveAbsent = "absent"

var winDSCCredentialType = cty.Object(map[string]cty.Type{"user": cty.String, "password": cty.String})

func winDSCSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: winExperimental + "One PowerShell DSC resource on a Windows host, run with Invoke-DscResource in Windows PowerShell 5.1, as Ansible's win_dsc runs it. The resource's Test decides whether the step is in sync, so the step is exactly as precise as the resource.",
		Attributes: map[string]*configschema.Attribute{
			"id":             {Type: cty.String, Computed: true},
			"revision":       revisionAttr(),
			"resource_name":  {Type: cty.String, Required: true, Description: "The DSC resource, such as \"Environment\" or \"Registry\"."},
			"module_name":    {Type: cty.String, Required: true, Description: "The module the resource is in, such as \"PSDesiredStateConfiguration\" for the built-in ones. It must already be on the host: Conn3x never installs modules."},
			"module_version": {Type: cty.String, Optional: true, Description: "The module's version, such as \"9.1.0\". The newest installed when unset."},
			"properties":     {Type: cty.DynamicPseudoType, Required: true, Description: "The resource's properties, by the names it declares, each a string, number or bool, or a list of them. Each value becomes the type the resource declares; a name it doesn't declare is refused. Values go to the host as data and are never run as PowerShell."},
			"credentials_wo": {Type: cty.Map(winDSCCredentialType), Optional: true, Sensitive: true, WriteOnly: true,
				Description: "Write-only: PSCredential properties, such as PsDscRunAsCredential, by name, each { user, password }, never kept in state."},
			"credentials_hmac": {Type: cty.String, Computed: true, Description: "An HMAC of credentials_wo, keyed outside state, so a changed password plans an update."},
			"on_remove":        {Type: cty.String, Optional: true, Computed: true, Description: "What happens on the host when this resource is removed: \"forget\" (default) leaves it, \"absent\" runs Set with Ensure = \"Absent\", for a resource that declares Ensure."},
			"current":          {Type: cty.Map(cty.String), Computed: true, Description: "What the resource's Get returned at the last refresh for each property in properties, a list's items joined by \", \". Null when Get failed."},
			"key_properties":   {Type: cty.List(cty.String), Computed: true, Description: "The properties that are keys of the resource, such as Name: changing one is another instance, so it replaces the step."},
			"in_sync":          {Type: cty.Bool, Computed: true, Description: "Whether the resource's Test said the host was in the desired state at the last refresh."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

// winDSCValue turns one property value into what windows.DSC takes.
func winDSCValue(v cty.Value, list bool) (any, error) {
	ty := v.Type()
	switch {
	case v.IsNull():
		return nil, errors.New("is null")
	case ty == cty.String:
		return v.AsString(), nil
	case ty == cty.Number:
		return json.Number(v.AsBigFloat().Text('f', -1)), nil
	case ty == cty.Bool:
		return v.True(), nil
	case list && (ty.IsListType() || ty.IsTupleType() || ty.IsSetType()):
		out := []any{}
		for it := v.ElementIterator(); it.Next(); {
			_, e := it.Element()
			x, err := winDSCValue(e, false)
			if err != nil {
				return nil, err
			}
			out = append(out, x)
		}
		return out, nil
	}
	return nil, errors.New("must be a string, number or bool, or a list of them")
}

func winDSCFrom(v cty.Value) (windows.DSC, error) {
	d := windows.DSC{Resource: stringOr(v.GetAttr("resource_name"), ""), Module: stringOr(v.GetAttr("module_name"), ""), Version: stringOr(v.GetAttr("module_version"), ""), Properties: map[string]any{}}
	props := v.GetAttr("properties")
	if props.IsNull() || !props.Type().IsObjectType() && !props.Type().IsMapType() {
		return d, errors.New("properties must be a map of the resource's properties")
	}
	for name, val := range props.AsValueMap() {
		x, err := winDSCValue(val, true)
		if err != nil {
			return d, fmt.Errorf("property %s %w", name, err)
		}
		d.Properties[name] = x
	}
	return d, d.Validate()
}

func winDSCCredentials(cfg cty.Value) map[string]windows.DSCCredential {
	wo := cfg.GetAttr("credentials_wo")
	if wo.IsNull() || !wo.IsWhollyKnown() {
		return nil
	}
	out := map[string]windows.DSCCredential{}
	for name, c := range wo.AsValueMap() {
		out[name] = windows.DSCCredential{User: stringOr(c.GetAttr("user"), ""), Password: stringOr(c.GetAttr("password"), "")}
	}
	return out
}

func credentialNames(c map[string]windows.DSCCredential) []string {
	out := make([]string, 0, len(c))
	for n := range c {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func validateWinDSC(cfg cty.Value) tfdiags.Diagnostics {
	var diags tfdiags.Diagnostics
	if cfg.IsNull() {
		return diags
	}
	if r := cfg.GetAttr("on_remove"); known(r) && r.AsString() != onRemoveForget && r.AsString() != onRemoveAbsent {
		diags = diags.Append(attrError("on_remove", fmt.Sprintf("on_remove must be %q or %q, not %q", onRemoveForget, onRemoveAbsent, r.AsString())))
	}
	for _, a := range []string{"resource_name", "module_name", "module_version", "properties"} {
		if !cfg.GetAttr(a).IsWhollyKnown() {
			return diags
		}
	}
	d, err := winDSCFrom(cfg)
	if err != nil {
		return diags.Append(attrError("properties", err.Error()))
	}
	creds := winDSCCredentials(cfg)
	for name, c := range creds {
		if c.User == "" {
			diags = diags.Append(attrError("credentials_wo", fmt.Sprintf("credential %s needs a user", name)))
		}
		for p := range d.Properties {
			if strings.EqualFold(p, name) {
				diags = diags.Append(attrError("credentials_wo", fmt.Sprintf("%s is in both properties and credentials_wo", name)))
			}
		}
	}
	if len(creds) > 0 && stringOr(cfg.GetAttr("on_remove"), "") == onRemoveAbsent {
		diags = diags.Append(attrError("on_remove", "on_remove = \"absent\" can't send credentials_wo, which is write-only and gone by the time the step is removed"))
	}
	return diags
}

// winDSCHMAC is what state records for credentials_wo.
func winDSCHMAC(key []byte, v cty.Value, creds map[string]windows.DSCCredential) string {
	b, _ := json.Marshal(creds) // map keys come out sorted
	return passwordHMAC(key, passwordID("windows_dsc", stringOr(v.GetAttr("ssh").GetAttr("host"), ""), stringOr(v.GetAttr("resource_name"), "")), string(b))
}

// winDSCProp finds a property by name, ignoring case as PowerShell does.
func winDSCProp(props cty.Value, name string) cty.Value {
	if props.IsNull() || !props.IsKnown() || !props.Type().IsObjectType() && !props.Type().IsMapType() {
		return cty.NullVal(cty.DynamicPseudoType)
	}
	for k, v := range props.AsValueMap() {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return cty.NullVal(cty.DynamicPseudoType)
}

func planWinDSC(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	if req.ProposedNewState.IsNull() {
		return providers.PlanResourceChangeResponse{PlannedState: req.ProposedNewState}
	}
	vals := req.ProposedNewState.AsValueMap()
	vals["credentials_wo"] = cty.NullVal(cty.Map(winDSCCredentialType))
	vals["credentials_hmac"] = cty.NullVal(cty.String)
	var warning error
	if wo := req.Config.GetAttr("credentials_wo"); !wo.IsNull() {
		vals["credentials_hmac"] = cty.UnknownVal(cty.String)
		key, err := hmacKey(true)
		if err == nil && !req.PriorState.IsNull() {
			if stored := req.PriorState.GetAttr("credentials_hmac"); known(stored) {
				err = checkHMACKey(stored.AsString(), key)
			}
		}
		if err != nil {
			var resp providers.PlanResourceChangeResponse
			resp.Diagnostics = resp.Diagnostics.Append(attrError("credentials_wo", err.Error()))
			return resp
		}
		warning = hmacKeyPermissionWarning()
		next := cty.ObjectVal(vals)
		if wo.IsWhollyKnown() && known(next.GetAttr("ssh").GetAttr("host")) && known(next.GetAttr("resource_name")) {
			vals["credentials_hmac"] = cty.StringVal(winDSCHMAC(key, next, winDSCCredentials(req.Config)))
		}
	}
	req.ProposedNewState = cty.ObjectVal(vals)
	resp := planSyncedFold(req, "windows_dsc", []string{"resource_name", "module_name"}, []string{"properties", "module_version", "credentials_hmac"})
	if warning != nil {
		resp.Diagnostics = resp.Diagnostics.Append(tfdiags.SimpleWarning(warning.Error()))
	}
	p := resp.PlannedState
	if p.IsNull() {
		return resp
	}
	vals = p.AsValueMap()
	// Another value for a key property is another instance of the resource.
	if !req.PriorState.IsNull() {
		for _, k := range stringList(req.PriorState.GetAttr("key_properties")) {
			if !winDSCProp(req.PriorState.GetAttr("properties"), k).RawEquals(winDSCProp(vals["properties"], k)) {
				resp.RequiresReplace = append(resp.RequiresReplace, cty.GetAttrPath("properties"))
				break
			}
		}
	}
	// Get's answer can't be foretold, so a plan that runs Set leaves it unknown.
	if !p.GetAttr("in_sync").IsKnown() {
		vals["current"] = cty.UnknownVal(cty.Map(cty.String))
	}
	if req.PriorState.IsNull() || len(resp.RequiresReplace) > 0 {
		vals["key_properties"] = cty.UnknownVal(cty.List(cty.String))
	}
	resp.PlannedState = cty.ObjectVal(vals)
	return resp
}

// winDSCResolve finds the resource and types the step's properties for it.
func winDSCResolve(ctx context.Context, h *hostConn, v cty.Value, creds map[string]windows.DSCCredential) (windows.DSCResource, windows.DSCProps, error) {
	d, err := winDSCFrom(v)
	if err != nil {
		return windows.DSCResource{}, windows.DSCProps{}, err
	}
	res, err := windows.ResolveDSC(ctx, h.raw(), d)
	if err != nil {
		return res, windows.DSCProps{}, err
	}
	p, err := windows.TypeDSC(d, res, credentialNames(creds))
	return res, p, err
}

func winDSCState(v cty.Value, s windows.DSCState, p windows.DSCProps) cty.Value {
	vals := withSync(v, s.InSync).AsValueMap()
	vals["current"] = cty.NullVal(cty.Map(cty.String))
	if s.Current != nil {
		cur := map[string]cty.Value{}
		for k, x := range s.Current {
			cur[k] = cty.StringVal(x)
		}
		vals["current"] = cty.MapValEmpty(cty.String)
		if len(cur) > 0 {
			vals["current"] = cty.MapVal(cur)
		}
	}
	vals["key_properties"] = stringListVal(p.Keys())
	return cty.ObjectVal(vals)
}

func readWinDSC(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	resp := providers.ReadResourceResponse{NewState: req.PriorState}
	// credentials_wo isn't in state, and Test without it, as SYSTEM or
	// without a required credential, would answer for something else.
	if req.PriorState.IsNull() || !req.PriorState.GetAttr("credentials_hmac").IsNull() {
		return resp
	}
	h, err := winHost(ctx, req.PriorState.GetAttr("ssh"))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
		return resp
	}
	res, p, err := winDSCResolve(ctx, h, req.PriorState, nil)
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_dsc: %w", err))
		return resp
	}
	s, err := windows.TestDSC(ctx, h.raw(), res, p)
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_dsc: %w", err))
		return resp
	}
	resp.NewState = winDSCState(req.PriorState, s, p)
	return resp
}

func applyWinDSC(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	var resp providers.ApplyResourceChangeResponse
	fail := func(err error) providers.ApplyResourceChangeResponse {
		resp.Diagnostics = resp.Diagnostics.Append(fmt.Errorf("windows_dsc: %w", err))
		return resp
	}
	v, remove := req.PlannedState, req.PlannedState.IsNull()
	if remove {
		resp.NewState = req.PlannedState
		if req.PriorState.IsNull() || stringOr(req.PriorState.GetAttr("on_remove"), "") != onRemoveAbsent {
			return resp
		}
		v = req.PriorState
	} else if !req.PriorState.IsNull() && req.PlannedState.GetAttr("in_sync").IsKnown() {
		// Only on_remove changed: nothing to run.
		resp.NewState = req.PlannedState
		return resp
	}
	var creds map[string]windows.DSCCredential
	if !remove {
		creds = winDSCCredentials(req.Config)
		if !req.PlannedState.GetAttr("credentials_hmac").IsNull() && creds == nil {
			return fail(errors.New("credentials_wo didn't reach the apply; it's write-only, so set it in the step's config"))
		}
	}
	h, err := winHost(ctx, v.GetAttr("ssh"))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
		return resp
	}
	res, p, err := winDSCResolve(ctx, h, v, creds)
	if err != nil {
		return fail(err)
	}
	if stringOr(v.GetAttr("on_remove"), "") == onRemoveAbsent && !res.HasEnsure() {
		return fail(fmt.Errorf("on_remove = \"absent\" sets Ensure, which %s doesn't declare", res.Name))
	}
	if remove {
		p = p.Absent(res)
	}
	s, err := windows.ApplyDSC(ctx, h.raw(), res, p, creds)
	if err != nil {
		return fail(err)
	}
	if s.Reboot {
		resp.Diagnostics = resp.Diagnostics.Append(tfdiags.SimpleWarning(fmt.Sprintf("windows_dsc: %s says Windows must restart to finish; a windows_reboot step after this one does that", res.Name)))
	}
	if !s.InSync && !s.Reboot {
		return fail(fmt.Errorf("%s's Set ran, but its Test still says the host isn't in the desired state", res.Name))
	}
	if remove {
		return resp
	}
	vals := winDSCState(v, s, p).AsValueMap()
	vals["credentials_wo"] = cty.NullVal(cty.Map(winDSCCredentialType))
	if creds != nil {
		key, err := hmacKey(true)
		if err != nil {
			return fail(err)
		}
		vals["credentials_hmac"] = cty.StringVal(winDSCHMAC(key, v, creds))
	}
	resp.NewState = cty.ObjectVal(vals)
	return resp
}
