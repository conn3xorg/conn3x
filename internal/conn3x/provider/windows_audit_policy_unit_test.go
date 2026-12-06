// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"sync"
	"testing"

	"github.com/zclconf/go-cty/cty"
)

// A name in the host's language resolves to the GUID once; every read after
// it, and the write, go by the GUID.
func TestWinAuditPolicyLifecycle(t *testing.T) {
	const typ, guid = "conn3x_windows_audit_policy", "{0CCE9215-69AE-11D9-BED3-505054503030}"
	h := newWinFakeHost(t)
	h.on("apply_audit_policy.ps1", nil)
	list := map[string]any{"subcategories": []string{"{0cce9215-69ae-11d9-bed3-505054503030}\tAnmelden"}}
	var mu sync.Mutex
	var flags []any
	set := func(l map[string]any, f ...any) {
		mu.Lock()
		defer mu.Unlock()
		if l != nil {
			list = l
		}
		if f != nil {
			flags = f
		}
	}
	h.onFunc("read_audit_policy.ps1", func(a map[string]any) (any, string) {
		mu.Lock()
		defer mu.Unlock()
		if a["list"] == true {
			return list, ""
		}
		f := flags[0]
		if len(flags) > 1 {
			flags = flags[1:]
		}
		return map[string]any{"flags": f}, ""
	})
	set(nil, 1, 3)
	cfg := h.step(typ, map[string]cty.Value{"subcategory": cty.StringVal("Anmelden"), "failure": cty.True})
	if p := h.plan(typ, cty.NullVal(cfg.Type()), cfg).PlannedState; p.GetAttr("guid").IsKnown() {
		t.Errorf("a new step's guid was planned as %#v", p.GetAttr("guid"))
	}
	state := h.create(typ, cfg)
	if !winSynced(t, state) || state.GetAttr("guid").AsString() != guid {
		t.Errorf("state %#v", state)
	}
	if got := h.sent("apply_audit_policy.ps1"); len(got) != 1 || got[0]["guid"] != guid || got[0]["flags"] != float64(3) {
		t.Errorf("apply sent %v", got)
	}
	lists := 0
	for _, r := range h.sent("read_audit_policy.ps1") {
		if r["list"] == true {
			lists++
		}
	}
	if lists != 1 {
		t.Errorf("listed the host's subcategories %d times, want once", lists)
	}

	n := len(h.sent("read_audit_policy.ps1"))
	r := h.read(typ, state)
	reads := h.sent("read_audit_policy.ps1")
	if r.Diagnostics.HasErrors() || !winSynced(t, r.NewState) || len(reads) != n+1 || reads[n]["guid"] != guid {
		t.Errorf("refresh: %v, reads %v", r.Diagnostics.Err(), reads[n:])
	}
	if p := h.plan(typ, state, cfg).PlannedState; p.GetAttr("guid").AsString() != guid || !p.GetAttr("in_sync").True() {
		t.Errorf("a clean plan: %#v", p)
	}
	set(nil, 1)
	if r := h.read(typ, state); winSynced(t, r.NewState) {
		t.Error("failure auditing turned off read as in sync")
	}

	// Removing the step leaves the setting: nothing runs.
	n = len(h.sent("apply_audit_policy.ps1"))
	if r := h.destroy(typ, state); r.Diagnostics.HasErrors() || len(h.sent("apply_audit_policy.ps1")) != n {
		t.Errorf("destroy: %v, applies %d", r.Diagnostics.Err(), len(h.sent("apply_audit_policy.ps1")))
	}

	// A write that doesn't stick, as under a Group Policy, is an error.
	winSysErr(t, winSysApply(h, typ, cfg), "isn't set as configured")
	// A name the host doesn't know says what to give instead.
	set(map[string]any{"subcategories": []string{}})
	winSysErr(t, winSysApply(h, typ, cfg), "or its GUID")
	if d := resourceTypes[typ].validate(h.step(typ, map[string]cty.Value{"subcategory": cty.StringVal("Logon")})); !d.HasErrors() {
		t.Error("neither success nor failure passed validation")
	}
}
