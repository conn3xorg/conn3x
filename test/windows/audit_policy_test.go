// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build windowshost

package windowshost

import (
	"context"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
)

// Failure auditing for Logon is turned on, turned off by hand with auditpol,
// seen as drift and turned back on. Logon's setting is put back however the
// test ends.
func TestAuditPolicyFlow(t *testing.T) {
	const logon = "{0CCE9215-69AE-11D9-BED3-505054503030}"
	f := newFlow(t)
	c := connect(t)
	ctx := context.Background()
	orig, err := windows.ReadAuditPolicy(ctx, c, logon)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		p := windows.AuditPolicy{Subcategory: logon, Success: &orig.Success, Failure: &orig.Failure}
		if err := windows.ApplyAuditPolicy(context.Background(), c, p, logon); err != nil {
			t.Errorf("putting Logon back: %v", err)
		}
	})
	off := false
	if err := windows.ApplyAuditPolicy(ctx, c, windows.AuditPolicy{Subcategory: logon, Failure: &off}, logon); err != nil {
		t.Fatal(err)
	}

	f.cycle(`step "audit_logon" {
    windows_audit_policy {
      subcategory = "Logon"
      failure     = true
    }
  }`, func() {
		run(t, c, `auditpol.exe /set /subcategory:'`+logon+`' /failure:disable | Out-Null`, nil)
	})
	a, err := windows.ReadAuditPolicy(ctx, c, logon)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Failure || a.Success != orig.Success {
		t.Errorf("Logon after the last apply: %+v, success was %v", a, orig.Success)
	}
}
