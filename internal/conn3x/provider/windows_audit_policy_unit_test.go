// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"testing"

	"github.com/zclconf/go-cty/cty"
)

func winAuditCSV(setting string) map[string]any {
	return map[string]any{"code": 0, "text": "Computername,Richtlinienziel,Unterkategorie,Unterkategorie-GUID,Einschlusseinstellung,Ausschlusseinstellung\n" +
		"WEB01,System,Anmelden,{0CCE9215-69AE-11D9-BED3-505054503030}," + setting + ",\n"}
}

// The name resolves to the GUID once; every read after it, and the write,
// use the GUID, so a German host's localised answer still matches.
func TestWinAuditPolicyLifecycle(t *testing.T) {
	const typ, guid = "conn3x_windows_audit_policy", "{0CCE9215-69AE-11D9-BED3-505054503030}"
	h := newWinFakeHost(t)
	h.on("apply_audit_policy.ps1", nil)
	winSysSeq(h, "read_audit_policy.ps1", winAuditCSV("Erfolg"), winAuditCSV("Erfolg und Fehler"))
	cfg := h.step(typ, map[string]cty.Value{"subcategory": cty.StringVal("Anmelden"), "failure": cty.True})
	if p := h.plan(typ, cty.NullVal(cfg.Type()), cfg).PlannedState; p.GetAttr("guid").IsKnown() {
		t.Errorf("a new step's guid was planned as %#v", p.GetAttr("guid"))
	}
	state := h.create(typ, cfg)
	if !winSynced(t, state) || state.GetAttr("guid").AsString() != guid {
		t.Errorf("state %#v", state)
	}
	reads := h.sent("read_audit_policy.ps1")
	if len(reads) != 2 || reads[0]["subcategory"] != "Anmelden" || reads[1]["subcategory"] != guid {
		t.Errorf("reads %v", reads)
	}
	if got := h.sent("apply_audit_policy.ps1"); len(got) != 1 || got[0]["guid"] != guid || got[0]["failure"] != "enable" || got[0]["success"] != "" {
		t.Errorf("apply sent %v", got)
	}

	r := h.read(typ, state)
	if r.Diagnostics.HasErrors() || !winSynced(t, r.NewState) || h.sent("read_audit_policy.ps1")[2]["subcategory"] != guid {
		t.Errorf("refresh: %v", r.Diagnostics.Err())
	}
	if p := h.plan(typ, state, cfg).PlannedState; p.GetAttr("guid").AsString() != guid || !p.GetAttr("in_sync").True() {
		t.Errorf("a clean plan: %#v", p)
	}
	h.on("read_audit_policy.ps1", winAuditCSV("Keine Überwachung"))
	if r := h.read(typ, state); winSynced(t, r.NewState) {
		t.Error("failure auditing turned off read as in sync")
	}

	// Removing the step leaves the setting: nothing runs.
	n := len(h.sent("apply_audit_policy.ps1"))
	if r := h.destroy(typ, state); r.Diagnostics.HasErrors() || len(h.sent("apply_audit_policy.ps1")) != n {
		t.Errorf("destroy: %v, applies %d", r.Diagnostics.Err(), len(h.sent("apply_audit_policy.ps1")))
	}

	// A write that doesn't stick, as under a Group Policy, is an error.
	h.on("read_audit_policy.ps1", winAuditCSV("Erfolg"))
	winSysErr(t, winSysApply(h, typ, cfg), "isn't set as configured")
	// A name the host doesn't know says to give its own name or the GUID.
	h.on("read_audit_policy.ps1", map[string]any{"code": 87, "text": "Error 0x00000057 occurred:"})
	winSysErr(t, winSysApply(h, typ, cfg), "or its GUID")
	if d := resourceTypes[typ].validate(h.step(typ, map[string]cty.Value{"subcategory": cty.StringVal("Logon")})); !d.HasErrors() {
		t.Error("neither success nor failure passed validation")
	}
}
