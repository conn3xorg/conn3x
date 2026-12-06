// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/zclconf/go-cty/cty"
)

// winDSCEnv is the Environment resource as read_dsc_resource.ps1 answers.
func winDSCEnv(ensure bool) map[string]any {
	props := []map[string]any{
		{"name": "Name", "type": "String", "key": true, "required": true},
		{"name": "Value", "type": "String"},
		{"name": "Path", "type": "Boolean"},
		{"name": "PsDscRunAsCredential", "type": "Instance", "class": "MSFT_Credential"},
	}
	if ensure {
		props = append(props, map[string]any{"name": "Ensure", "type": "String"})
	}
	return map[string]any{"wsman": true, "versions": []string{"1.1"}, "name": "Environment", "module": "PSDesiredStateConfiguration", "module_version": "1.1", "properties": props}
}

func winDSCSent(h *winFakeHost, script string, i int) map[string]any {
	h.t.Helper()
	sent := h.sent(script)
	if len(sent) <= i {
		h.t.Fatalf("%s ran %d times", script, len(sent))
	}
	out := map[string]any{}
	for _, p := range sent[i]["properties"].([]any) {
		p := p.(map[string]any)
		out[p["name"].(string)] = p["list"].([]any)[0]
	}
	return out
}

func TestWinDSCLifecycle(t *testing.T) {
	const typ = "conn3x_windows_dsc"
	h := newWinFakeHost(t)
	var mu sync.Mutex
	value, inSync := "a$(x)`n", true
	h.on("read_dsc_resource.ps1", winDSCEnv(true))
	h.onFunc("read_dsc.ps1", func(map[string]any) (any, string) {
		mu.Lock()
		defer mu.Unlock()
		return map[string]any{"in_sync": inSync, "got": true, "current": map[string]any{"Name": []string{"CONN3X_T"}, "Value": []string{value}}}, ""
	})
	h.onFunc("apply_dsc.ps1", func(a map[string]any) (any, string) {
		return map[string]any{"in_sync": true, "changed": true, "got": true, "current": map[string]any{"Name": []string{"CONN3X_T"}, "Value": []string{"a$(x)`n"}}}, ""
	})
	props := func(name, value string) cty.Value {
		return cty.ObjectVal(map[string]cty.Value{"Name": cty.StringVal(name), "Value": cty.StringVal(value), "Ensure": cty.StringVal("Present")})
	}
	step := func(p cty.Value) cty.Value {
		return h.step(typ, map[string]cty.Value{"resource_name": cty.StringVal("Environment"), "module_name": cty.StringVal("PSDesiredStateConfiguration"),
			"properties": p, "on_remove": cty.StringVal("absent")})
	}
	cfg := step(props("CONN3X_T", "a$(x)`n"))

	state := h.create(typ, cfg)
	if !winSynced(t, state) || state.GetAttr("current").Index(cty.StringVal("Value")).AsString() != "a$(x)`n" ||
		!state.GetAttr("key_properties").RawEquals(cty.ListVal([]cty.Value{cty.StringVal("Name")})) {
		t.Fatalf("state %#v", state)
	}
	if got := winDSCSent(h, "apply_dsc.ps1", 0); got["Value"] != "a$(x)`n" || got["Name"] != "CONN3X_T" || got["Ensure"] != "Present" {
		t.Errorf("apply sent %v", got)
	}

	// A clean plan, then drift: Test says no, and current shows Get's value.
	if p := h.plan(typ, state, cfg).PlannedState; !p.GetAttr("in_sync").True() {
		t.Errorf("a clean plan: %#v", p)
	}
	mu.Lock()
	value, inSync = "changed", false
	mu.Unlock()
	r := h.read(typ, state)
	if r.Diagnostics.HasErrors() || winSynced(t, r.NewState) || r.NewState.GetAttr("current").Index(cty.StringVal("Value")).AsString() != "changed" {
		t.Fatalf("drift: %v %#v", r.Diagnostics.Err(), r.NewState)
	}
	if p := h.plan(typ, r.NewState, cfg); p.PlannedState.GetAttr("in_sync").IsKnown() || p.PlannedState.GetAttr("current").IsKnown() || len(p.RequiresReplace) != 0 {
		t.Errorf("the drift plan: %#v, replace %v", p.PlannedState, p.RequiresReplace)
	}
	// Another Name is another variable: replace. Another Value isn't.
	if p := h.plan(typ, state, step(props("CONN3X_OTHER", "a$(x)`n"))); len(p.RequiresReplace) != 1 {
		t.Errorf("a new key planned replace %v", p.RequiresReplace)
	}
	if p := h.plan(typ, state, step(props("CONN3X_T", "b"))); len(p.RequiresReplace) != 0 || p.PlannedState.GetAttr("in_sync").IsKnown() {
		t.Errorf("a new value planned replace %v", p.RequiresReplace)
	}

	// Removal with on_remove = "absent" sends the key and Ensure = Absent.
	if r := h.destroy(typ, state); r.Diagnostics.HasErrors() {
		t.Fatal(r.Diagnostics.Err())
	}
	if got := winDSCSent(h, "apply_dsc.ps1", 1); fmt.Sprint(got) != "map[Ensure:Absent Name:CONN3X_T]" {
		t.Errorf("removal sent %v", got)
	}

	// A property the resource doesn't declare fails, naming the ones it does.
	bad := step(cty.ObjectVal(map[string]cty.Value{"Name": cty.StringVal("A"), "Colour": cty.StringVal("red")}))
	winSysErr(t, winSysApply(h, typ, bad), "Environment has no property Colour; it declares Ensure, Name, Path, PsDscRunAsCredential, Value")
	r = h.read(typ, objWith(state, "properties", bad.GetAttr("properties")))
	if !r.Diagnostics.HasErrors() || !strings.Contains(r.Diagnostics.Err().Error(), "no property Colour") {
		t.Errorf("refresh with an unknown property: %v", r.Diagnostics.Err())
	}

	// on_remove = "absent" needs Ensure.
	h.on("read_dsc_resource.ps1", winDSCEnv(false))
	winSysErr(t, winSysApply(h, typ, step(cty.ObjectVal(map[string]cty.Value{"Name": cty.StringVal("A")}))), "sets Ensure, which Environment doesn't declare")
}

// credentials_wo reaches apply_dsc.ps1 and nowhere else: not the plan, not
// state, and no refresh runs Test without it.
func TestWinDSCCredentials(t *testing.T) {
	t.Setenv(hmacKeyEnv, strings.Repeat("k", 32))
	const typ, secret = "conn3x_windows_dsc", "s3ntinel-dsc-pw"
	h := newWinFakeHost(t)
	h.on("read_dsc_resource.ps1", winDSCEnv(true))
	h.on("apply_dsc.ps1", map[string]any{"in_sync": true, "changed": true, "got": false})
	creds := func(pw string) cty.Value {
		return cty.MapVal(map[string]cty.Value{"PsDscRunAsCredential": cty.ObjectVal(map[string]cty.Value{"user": cty.StringVal(`LAB\svc`), "password": cty.StringVal(pw)})})
	}
	step := func(pw string) cty.Value {
		return h.step(typ, map[string]cty.Value{"resource_name": cty.StringVal("Environment"), "module_name": cty.StringVal("PSDesiredStateConfiguration"),
			"properties": cty.ObjectVal(map[string]cty.Value{"Name": cty.StringVal("A")}), "credentials_wo": creds(pw)})
	}
	cfg := step(secret)
	planned := h.plan(typ, cty.NullVal(cfg.Type()), cfg).PlannedState
	state := h.create(typ, cfg)
	for what, v := range map[string]cty.Value{"plan": planned, "state": state} {
		if !v.GetAttr("credentials_wo").IsNull() || strings.Contains(fmt.Sprintf("%#v", v), secret) {
			t.Errorf("%s holds credentials_wo: %#v", what, v)
		}
	}
	if !strings.Contains(state.GetAttr("credentials_hmac").AsString(), "hmac-sha256:") || !planned.GetAttr("credentials_hmac").RawEquals(state.GetAttr("credentials_hmac")) {
		t.Errorf("credentials_hmac planned %#v, applied %#v", planned.GetAttr("credentials_hmac"), state.GetAttr("credentials_hmac"))
	}
	sent := h.sent("apply_dsc.ps1")[0]["credentials"].([]any)[0].(map[string]any)
	if sent["name"] != "PsDscRunAsCredential" || sent["password"] != secret {
		t.Errorf("apply sent %v", sent)
	}
	for _, c := range h.sent("read_dsc_resource.ps1") {
		if strings.Contains(fmt.Sprint(c), secret) {
			t.Errorf("a read got the password: %v", c)
		}
	}
	// No refresh runs Test without the credentials.
	if r := h.read(typ, state); r.Diagnostics.HasErrors() || !r.NewState.RawEquals(state) || len(h.sent("read_dsc.ps1")) != 0 {
		t.Errorf("refresh: %v, read_dsc ran %d times", r.Diagnostics.Err(), len(h.sent("read_dsc.ps1")))
	}
	// The same password plans nothing; another one applies again.
	if p := h.plan(typ, state, cfg).PlannedState; !p.GetAttr("in_sync").True() {
		t.Errorf("same password: %#v", p)
	}
	if p := h.plan(typ, state, step("an0ther")).PlannedState; p.GetAttr("in_sync").IsKnown() {
		t.Errorf("a new password planned nothing: %#v", p)
	}
}

func TestWinDSCValidate(t *testing.T) {
	h := newWinFakeHost(t)
	base := map[string]cty.Value{"resource_name": cty.StringVal("Environment"), "module_name": cty.StringVal("PSDesiredStateConfiguration"),
		"properties": cty.ObjectVal(map[string]cty.Value{"Name": cty.StringVal("A")})}
	with := func(k string, v cty.Value) cty.Value {
		attrs := map[string]cty.Value{}
		for a, x := range base {
			attrs[a] = x
		}
		attrs[k] = v
		return h.step("conn3x_windows_dsc", attrs)
	}
	cred := cty.MapVal(map[string]cty.Value{"PsDscRunAsCredential": cty.ObjectVal(map[string]cty.Value{"user": cty.StringVal("u"), "password": cty.StringVal("p")})})
	if d := validateWinDSC(with("module_version", cty.StringVal("1.1"))); d.HasErrors() {
		t.Error(d.Err())
	}
	for msg, cfg := range map[string]cty.Value{
		`on_remove must be "forget" or "absent"`:       with("on_remove", cty.StringVal("delete")),
		"must be a string, number or bool":             with("properties", cty.ObjectVal(map[string]cty.Value{"Name": cty.ObjectVal(map[string]cty.Value{"a": cty.StringVal("b")})})),
		"property Name is null":                        with("properties", cty.ObjectVal(map[string]cty.Value{"Name": cty.NullVal(cty.String)})),
		"properties must be a map":                     with("properties", cty.StringVal("Name=A")),
		"resource_name \"Env*\"":                       with("resource_name", cty.StringVal("Env*")),
		"in both properties and credentials_wo":        with("credentials_wo", cty.MapVal(map[string]cty.Value{"name": cty.ObjectVal(map[string]cty.Value{"user": cty.StringVal("u"), "password": cty.StringVal("p")})})),
		"credential PsDscRunAsCredential needs a user": with("credentials_wo", cty.MapVal(map[string]cty.Value{"PsDscRunAsCredential": cty.ObjectVal(map[string]cty.Value{"user": cty.StringVal(""), "password": cty.StringVal("p")})})),
	} {
		if d := validateWinDSC(cfg); !d.HasErrors() || !strings.Contains(d.Err().Error(), msg) {
			t.Errorf("want %q, got %v", msg, d.Err())
		}
	}
	absent := with("credentials_wo", cred).AsValueMap()
	absent["on_remove"] = cty.StringVal("absent")
	if d := validateWinDSC(cty.ObjectVal(absent)); !d.HasErrors() || !strings.Contains(d.Err().Error(), "write-only and gone") {
		t.Errorf("absent with credentials: %v", d.Err())
	}
}

func objWith(v cty.Value, k string, x cty.Value) cty.Value {
	vals := v.AsValueMap()
	vals[k] = x
	return cty.ObjectVal(vals)
}
