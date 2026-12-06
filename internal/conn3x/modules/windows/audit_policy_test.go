// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"strings"
	"testing"
)

const logonGUID = "{0CCE9215-69AE-11D9-BED3-505054503030}"

func TestParseAuditPolicy(t *testing.T) {
	for out, want := range map[string]ActualAuditPolicy{
		// English, as auditpol /get /subcategory:Logon /r prints it, blank line and all.
		"\nMachine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\nWEB01,System,Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,\n": {GUID: logonGUID, Success: true, Failure: true},
		"Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\nWEB01,System,Logon," + logonGUID + ",No Auditing,\n":                                {GUID: logonGUID},
		// German: header, name and setting are all translated.
		"Computername,Richtlinienziel,Unterkategorie,Unterkategorie-GUID,Einschlusseinstellung,Ausschlusseinstellung\nWEB01,System,Anmelden," + logonGUID + ",Fehler,\n":            {GUID: logonGUID, Failure: true},
		"Computername,Richtlinienziel,Unterkategorie,Unterkategorie-GUID,Einschlusseinstellung,Ausschlusseinstellung\nWEB01,System,Anmelden," + logonGUID + ",Keine Überwachung,\n": {GUID: logonGUID},
		"Computername,Richtlinienziel,Unterkategorie,Unterkategorie-GUID,Einschlusseinstellung,Ausschlusseinstellung\nWEB01,System,Anmelden," + logonGUID + ",Erfolg und Fehler,\n": {GUID: logonGUID, Success: true, Failure: true},
	} {
		got, err := parseAuditPolicy(out)
		if err != nil || got != want {
			t.Errorf("%q: %+v %v, want %+v", out, got, err, want)
		}
	}
	for out, want := range map[string]string{
		"Machine Name,Policy Target\n":                   "no subcategory",
		"a,b,Logon," + logonGUID + ",Succès et échec,\n": `"Succès et échec"`,
		"a,\"b\n": "CSV",
		"Machine Name,Policy Target,Subcategory,Subcategory GUID\nx," + logonGUID: "no subcategory",
	} {
		if _, err := parseAuditPolicy(out); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", out, err, want)
		}
	}
}

func TestAuditPolicyValidateAndMatch(t *testing.T) {
	on, off := true, false
	for _, p := range []AuditPolicy{
		{Subcategory: "Logon", Failure: &on},
		{Subcategory: logonGUID, Success: &off},
		{Subcategory: "User / Device Claims", Success: &on},
		{Subcategory: "Modification de la stratégie d'audit", Success: &on},
	} {
		if err := p.Validate(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	for want, p := range map[string]AuditPolicy{
		"at least one":    {Subcategory: "Logon"},
		"isn't an audit":  {Subcategory: `Logon" /set`, Success: &on},
		"isn't an audit ": {Subcategory: "", Success: &on},
	} {
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), strings.TrimSpace(want)) {
			t.Errorf("%+v: %v, want %q", p, err, want)
		}
	}
	a := ActualAuditPolicy{GUID: logonGUID, Success: true}
	if !(AuditPolicy{Failure: &off}).Matches(a) || (AuditPolicy{Failure: &on}).Matches(a) || !(AuditPolicy{Success: &on, Failure: &off}).Matches(a) {
		t.Error("Matches")
	}
}

func TestAuditPolicyReadApply(t *testing.T) {
	ctx := context.Background()
	csv := "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\nWEB01,System,Logon," + logonGUID + ",Success,\n"
	f := &fake{answers: []map[string]any{ok(map[string]any{"code": 0, "text": csv})}}
	a, err := ReadAuditPolicy(ctx, f, "Logon")
	if err != nil || a != (ActualAuditPolicy{GUID: logonGUID, Success: true}) || args(f, 0)["subcategory"] != "Logon" {
		t.Errorf("%+v %v, sent %v", a, err, f.sent)
	}
	f = &fake{answers: []map[string]any{ok(map[string]any{"code": 87, "text": "Error 0x00000057 occurred:\nThe parameter is incorrect."})}}
	if _, err := ReadAuditPolicy(ctx, f, "Nonesuch"); err == nil || !strings.Contains(err.Error(), "auditpol exited 87: Error 0x00000057") {
		t.Errorf("unknown name: %v", err)
	}
	if _, err := ReadAuditPolicy(ctx, &fake{}, "a\"b"); err == nil {
		t.Error("read a bad name")
	}

	on, off := true, false
	f = &fake{answers: []map[string]any{ok(nil)}}
	if err := ApplyAuditPolicy(ctx, f, AuditPolicy{Subcategory: "Logon", Failure: &on}, logonGUID); err != nil {
		t.Fatal(err)
	}
	if got := args(f, 0); got["guid"] != logonGUID || got["failure"] != "enable" || got["success"] != "" {
		t.Errorf("sent %v", got)
	}
	f = &fake{answers: []map[string]any{ok(nil)}}
	if err := ApplyAuditPolicy(ctx, f, AuditPolicy{Subcategory: "Logon", Success: &off, Failure: &off}, logonGUID); err != nil || args(f, 0)["success"] != "disable" {
		t.Errorf("%v, sent %v", err, f.sent)
	}
	if err := ApplyAuditPolicy(ctx, &fake{}, AuditPolicy{Subcategory: "Logon", Failure: &on}, "Logon; x"); err == nil {
		t.Error("sent a bad GUID")
	}
}
