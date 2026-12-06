// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	"github.com/zclconf/go-cty/cty"
)

// winSeceditExport is what read_security_policy.ps1 answers: secedit's
// UTF-16 LE export, in base64, with MinimumPasswordLength at length.
func winSeceditExport(length string) string {
	text := "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength = " + length + "\r\nLockoutBadCount = 0\r\n[Event Audit]\r\nAuditSystemEvents = 0\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n"
	b := []byte{0xFF, 0xFE}
	for _, c := range utf16.Encode([]rune(text)) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestWinSecurityPolicyLifecycle(t *testing.T) {
	const typ = "conn3x_windows_security_policy"
	h := newWinFakeHost(t)
	var mu sync.Mutex
	length := []string{"0", "14"}
	set := func(l ...string) { mu.Lock(); length = l; mu.Unlock() }
	h.onFunc("read_security_policy.ps1", func(map[string]any) (any, string) {
		mu.Lock()
		defer mu.Unlock()
		l := length[0]
		if len(length) > 1 {
			length = length[1:]
		}
		return winSeceditExport(l), ""
	})
	h.on("apply_security_policy.ps1", nil)
	cfg := h.step(typ, map[string]cty.Value{"section": cty.StringVal("system access"), "key": cty.StringVal("MinimumPasswordLength"), "value": cty.StringVal("14")})

	state := h.create(typ, cfg)
	if !winSynced(t, state) || state.GetAttr("current").AsString() != "14" {
		t.Errorf("state %#v", state)
	}
	sent := h.sent("apply_security_policy.ps1")
	if len(sent) != 1 {
		t.Fatalf("apply sent %v", sent)
	}
	inf, _ := base64.StdEncoding.DecodeString(sent[0]["inf"].(string))
	if want := "[System Access]\r\nMinimumPasswordLength = 14\r\n"; !containsUTF16(inf, want) {
		t.Errorf("INF %x has no %q, spelled as the host spells the section", inf, want)
	}

	// A clean plan, then drift: the plan shows the host's 8 going to 14.
	if p := h.plan(typ, state, cfg).PlannedState; !p.GetAttr("in_sync").True() {
		t.Errorf("a clean plan: %#v", p)
	}
	set("8")
	r := h.read(typ, state)
	if r.Diagnostics.HasErrors() || winSynced(t, r.NewState) || r.NewState.GetAttr("current").AsString() != "8" {
		t.Fatalf("drift: %v %#v", r.Diagnostics.Err(), r.NewState)
	}
	if p := h.plan(typ, r.NewState, cfg).PlannedState; p.GetAttr("in_sync").IsKnown() || p.GetAttr("current").AsString() != "14" {
		t.Errorf("the drift plan: %#v", p)
	}

	// Removing the step leaves the key: nothing runs.
	n := len(h.applied())
	if r := h.destroy(typ, state); r.Diagnostics.HasErrors() || len(h.applied()) != n {
		t.Errorf("destroy: %v, applies %v", r.Diagnostics.Err(), h.applied())
	}

	// A value that doesn't stick, as under a domain Group Policy, is an error.
	set("8")
	winSysErr(t, winSysApply(h, typ, cfg), "is still 8 after secedit set it; a domain Group Policy may set it")
	// A key secedit doesn't know never shows up.
	unknown := h.step(typ, map[string]cty.Value{"section": cty.StringVal("System Access"), "key": cty.StringVal("NoSuchKey"), "value": cty.StringVal("1")})
	winSysErr(t, winSysApply(h, typ, unknown), "has no key NoSuchKey after secedit set it")
	// A section the export doesn't have fails the read.
	other := h.step(typ, map[string]cty.Value{"section": cty.StringVal("Kerberos Policy"), "key": cty.StringVal("MaxTicketAge"), "value": cty.StringVal("10")})
	winSysErr(t, winSysApply(h, typ, other), "no [Kerberos Policy] section")

	bad := h.step(typ, map[string]cty.Value{"section": cty.StringVal("Privilege Rights"), "key": cty.StringVal("SeDebugPrivilege"), "value": cty.StringVal("*S-1-5-32-544")})
	if d := resourceTypes[typ].validate(bad); !d.HasErrors() {
		t.Error("Privilege Rights passed validation")
	}
}

func containsUTF16(b []byte, s string) bool {
	u := make([]uint16, 0, len(b)/2)
	for i := 2; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:]))
	}
	return strings.Contains(string(utf16.Decode(u)), s)
}
