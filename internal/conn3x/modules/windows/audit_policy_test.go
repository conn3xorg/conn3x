// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"os"
	"strings"
	"testing"
)

const logonGUID = "{0CCE9215-69AE-11D9-BED3-505054503030}"

func TestAuditGUIDOf(t *testing.T) {
	for in, want := range map[string]string{
		"Logon":                                  logonGUID,
		"logon":                                  logonGUID,
		"User / Device Claims":                   "{0CCE9247-69AE-11D9-BED3-505054503030}",
		"Other Logon/Logoff Events":              "{0CCE921C-69AE-11D9-BED3-505054503030}",
		"Process Creation":                       "{0CCE922B-69AE-11D9-BED3-505054503030}",
		"Kerberos Authentication Service":        "{0CCE9242-69AE-11D9-BED3-505054503030}",
		"0cce9215-69ae-11d9-bed3-505054503030":   logonGUID,
		"{0cce9215-69ae-11d9-bed3-505054503030}": logonGUID,
		"Anmelden":                               "",
		"{0cce9215-69ae-11d9-bed3}":              "",
	} {
		if got := auditGUIDOf(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	// Every entry is a distinct, well-formed GUID: a typo in the table
	// would map two names to one subcategory.
	seen := map[string]string{}
	for name, g := range auditSubcategories {
		if auditGUIDOf(g) != g {
			t.Errorf("%s: %s isn't a GUID", name, g)
		}
		if other, dup := seen[g]; dup {
			t.Errorf("%s and %s both map to %s", name, other, g)
		}
		seen[g] = name
	}
	if len(auditSubcategories) != 58 {
		t.Errorf("%d subcategories, want the spec's 58", len(auditSubcategories))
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
		"isn't an audit":  {Subcategory: `Logon" x`, Success: &on},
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
	// The write is the whole setting, and neither is NONE (4), since 0
	// would leave it unchanged.
	both := ActualAuditPolicy{Success: true, Failure: true}
	for want, c := range map[uint32]struct {
		p AuditPolicy
		a ActualAuditPolicy
	}{
		3: {AuditPolicy{Failure: &on}, a},
		1: {AuditPolicy{Failure: &off}, both},
		2: {AuditPolicy{Success: &off}, both},
		4: {AuditPolicy{Success: &off, Failure: &off}, both},
	} {
		if got := c.p.auditFlags(c.a); got != want {
			t.Errorf("%+v over %+v: %d, want %d", c.p, c.a, got, want)
		}
	}
}

func TestAuditPolicyReadApply(t *testing.T) {
	ctx := context.Background()
	// A documented name or a GUID is read by GUID straight away.
	f := &fake{answers: []map[string]any{ok(map[string]any{"flags": 1})}}
	a, err := ReadAuditPolicy(ctx, f, "Logon")
	if err != nil || a != (ActualAuditPolicy{GUID: logonGUID, Success: true}) || args(f, 0)["guid"] != logonGUID || args(f, 0)["list"] != false {
		t.Errorf("%+v %v, sent %v", a, err, f.sent)
	}
	// A local name is looked up in the host's list first.
	f = &fake{answers: []map[string]any{
		ok(map[string]any{"subcategories": []string{"{0cce9216-69ae-11d9-bed3-505054503030}\tAbmelden", "{0cce9215-69ae-11d9-bed3-505054503030}\tAnmelden"}}),
		ok(map[string]any{"flags": 2}),
	}}
	a, err = ReadAuditPolicy(ctx, f, "anmelden")
	if err != nil || a != (ActualAuditPolicy{GUID: logonGUID, Failure: true}) || args(f, 0)["list"] != true || args(f, 1)["guid"] != logonGUID {
		t.Errorf("%+v %v, sent %v", a, err, f.sent)
	}
	f = &fake{answers: []map[string]any{ok(map[string]any{"subcategories": []string{"{0cce9215-69ae-11d9-bed3-505054503030}\tAnmelden"}})}}
	if _, err := ReadAuditPolicy(ctx, f, "Nonesuch"); err == nil || !strings.Contains(err.Error(), `no audit policy subcategory named "Nonesuch"`) {
		t.Errorf("unknown name: %v", err)
	}
	if _, err := ReadAuditPolicy(ctx, &fake{}, "a\"b"); err == nil {
		t.Error("read a bad name")
	}

	on, off := true, false
	// Both set: no read, the whole setting written.
	f = &fake{answers: []map[string]any{ok(nil)}}
	if err := ApplyAuditPolicy(ctx, f, AuditPolicy{Subcategory: "Logon", Success: &off, Failure: &off}, strings.ToLower(logonGUID)); err != nil {
		t.Fatal(err)
	}
	if got := args(f, 0); len(f.sent) != 1 || got["guid"] != logonGUID || got["flags"] != float64(auditNone) {
		t.Errorf("sent %v", f.sent)
	}
	// One set: the other is kept as the host has it.
	f = &fake{answers: []map[string]any{ok(map[string]any{"flags": 1}), ok(nil)}}
	if err := ApplyAuditPolicy(ctx, f, AuditPolicy{Subcategory: "Logon", Failure: &on}, logonGUID); err != nil {
		t.Fatal(err)
	}
	if got := args(f, 1); got["flags"] != float64(3) {
		t.Errorf("sent %v", got)
	}
	if err := ApplyAuditPolicy(ctx, &fake{}, AuditPolicy{Subcategory: "Logon", Failure: &on}, "Logon; x"); err == nil {
		t.Error("sent a bad GUID")
	}
}

// ps-rules.ps1 pins the read script's type, and needs pwsh to check it; this
// keeps the two copies the same where pwsh isn't installed.
func TestAuditReadTypePinned(t *testing.T) {
	typ := func(path, start string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, rest, ok := strings.Cut(string(b), start)
		body, _, ok2 := strings.Cut(rest, "\n'@")
		if !ok || !ok2 {
			t.Fatalf("no type in %s", path)
		}
		return body
	}
	if typ("read_audit_policy.ps1", "Add-Type -TypeDefinition @'\n") != typ("../../../../scripts/ps-rules.ps1", "$auditReadType = @'\n") {
		t.Error("read_audit_policy.ps1's type differs from the one ps-rules.ps1 pins")
	}
}
