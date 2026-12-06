// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"os"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"
)

func utf16LE(s string) []byte {
	out := []byte{0xFF, 0xFE}
	for _, c := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, c)
	}
	return out
}

// Trimmed from what secedit /export /areas SECURITYPOLICY writes.
const seceditExport = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordAge = 0\r\nMinimumPasswordLength = 0\r\nLockoutBadCount = 0\r\nNewGuestName = \"Gäst\"\r\n" +
	"[Event Audit]\r\nAuditSystemEvents = 0\r\n[Registry Values]\r\nMACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LimitBlankPasswordUse=4,1\r\n" +
	"MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\LegalNoticeCaption=1,\"\"\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n"

func TestParseSecedit(t *testing.T) {
	for name, b := range map[string][]byte{"utf-16": utf16LE(seceditExport), "utf-8": []byte("\xEF\xBB\xBF" + strings.ReplaceAll(seceditExport, "\r\n", "\n"))} {
		ini, err := parseSecedit(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, c := range []struct {
			p    SecurityPolicy
			want ActualSecurityPolicy
		}{
			{SecurityPolicy{Section: "system access", Key: "minimumpasswordlength"}, ActualSecurityPolicy{Section: "System Access", Key: "MinimumPasswordLength", Value: "0", Exists: true}},
			{SecurityPolicy{Section: "System Access", Key: "NewGuestName"}, ActualSecurityPolicy{Section: "System Access", Key: "NewGuestName", Value: `"Gäst"`, Exists: true}},
			{SecurityPolicy{Section: "Registry Values", Key: `MACHINE\System\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse`},
				ActualSecurityPolicy{Section: "Registry Values", Key: `MACHINE\System\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse`, Value: "4,1", Exists: true}},
			{SecurityPolicy{Section: "Registry Values", Key: `MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeCaption`},
				ActualSecurityPolicy{Section: "Registry Values", Key: `MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeCaption`, Value: `1,""`, Exists: true}},
			// A key the section doesn't list yet, as a security option never set.
			{SecurityPolicy{Section: "Event Audit", Key: "AuditLogonEvents"}, ActualSecurityPolicy{Section: "Event Audit", Key: "AuditLogonEvents"}},
		} {
			got, err := c.p.lookup(ini)
			if err != nil || got != c.want {
				t.Errorf("%s %+v: %+v %v, want %+v", name, c.p, got, err, c.want)
			}
		}
		if _, err := (SecurityPolicy{Section: "Kerberos Policy", Key: "MaxTicketAge"}).lookup(ini); err == nil || !strings.Contains(err.Error(), "no [Kerberos Policy] section; it has System Access, Event Audit, Registry Values") {
			t.Errorf("%s: a missing section: %v", name, err)
		}
	}
	for _, b := range [][]byte{nil, utf16LE("nothing here\r\n"), {0xFF, 0xFE, 0x41}} {
		if _, err := parseSecedit(b); err == nil {
			t.Errorf("%q parsed", b)
		}
	}
}

func TestSecurityPolicyMatches(t *testing.T) {
	for _, c := range []struct {
		want, have string
		ok         bool
	}{
		{"14", "14", true}, {"014", "14", true}, {"0", "00", true}, {"14", "8", false},
		{"Guest Account", `"Guest Account"`, true}, {`"Guest Account"`, `"Guest Account"`, true}, {"guest account", `"Guest Account"`, false},
		{"4,1", "4,1", true}, {"4,0", "4,1", false}, {`1,""`, `1,""`, true},
	} {
		if got := (SecurityPolicy{Value: c.want}).Matches(ActualSecurityPolicy{Value: c.have, Exists: true}); got != c.ok {
			t.Errorf("%q against %q: %v", c.want, c.have, got)
		}
	}
	if (SecurityPolicy{Value: "0"}).Matches(ActualSecurityPolicy{}) {
		t.Error("a key the host doesn't have matched")
	}
}

func TestSecurityPolicyValidate(t *testing.T) {
	if err := (SecurityPolicy{Section: "System Access", Key: "MinimumPasswordLength", Value: "14"}).Validate(); err != nil {
		t.Error(err)
	}
	for p, want := range map[SecurityPolicy]string{
		{Section: "Privilege Rights", Key: "SeDebugPrivilege", Value: "*S-1-5-32-544"}: "use windows_user_right",
		{Section: "privilege rights", Key: "SeDebugPrivilege", Value: "x"}:             "use windows_user_right",
		{Section: "Version", Key: "Revision", Value: "1"}:                              "describes secedit's file",
		{Section: "System Access", Key: "MinimumPasswordLength", Value: ""}:            "value is empty",
		{Section: "", Key: "MinimumPasswordLength", Value: "1"}:                        "section is empty",
		{Section: "System Access", Key: "A\r\n[x]", Value: "1"}:                        "control character",
		{Section: "System Access", Key: "MinimumPasswordLength", Value: "1\nB = 2"}:    "control character",
		{Section: "System Access", Key: "A=B", Value: "1"}:                             "has =",
		{Section: "System]", Key: "A", Value: "1"}:                                     "bracket",
		{Section: "System Access", Key: " A", Value: "1"}:                              "starts or ends with a space",
	} {
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", p, err, want)
		}
	}
}

func TestSecurityPolicyINF(t *testing.T) {
	got := securityPolicyINF(SecurityPolicy{Section: "system access", Key: "minimumpasswordlength", Value: "14"}, ActualSecurityPolicy{Section: "System Access", Key: "MinimumPasswordLength"})
	want := utf16LE("[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n[System Access]\r\nMinimumPasswordLength = 14\r\n")
	if !bytes.Equal(got, want) {
		t.Errorf("INF\n%x\nwant\n%x", got, want)
	}
	if !bytes.HasPrefix(got, []byte{0xFF, 0xFE, '[', 0, 'U', 0}) {
		t.Errorf("no UTF-16 LE BOM: % x", got[:6])
	}
}

func TestSecurityPolicyReadApply(t *testing.T) {
	ctx := context.Background()
	p := SecurityPolicy{Section: "System Access", Key: "LockoutBadCount", Value: "5"}
	f := &fake{answers: []map[string]any{ok(base64.StdEncoding.EncodeToString(utf16LE(seceditExport))), ok(nil)}}
	a, err := ReadSecurityPolicy(ctx, f, p)
	if err != nil || a.Value != "0" || p.Matches(a) {
		t.Fatalf("%+v %v", a, err)
	}
	if err := ApplySecurityPolicy(ctx, f, p, a); err != nil {
		t.Fatal(err)
	}
	inf, _ := base64.StdEncoding.DecodeString(f.sent[1]["args"].(map[string]any)["inf"].(string))
	if !bytes.Equal(inf, securityPolicyINF(p, a)) {
		t.Errorf("apply sent %x", inf)
	}
	if err := ApplySecurityPolicy(ctx, &fake{}, SecurityPolicy{Section: "Privilege Rights", Key: "SeDebugPrivilege", Value: "x"}, a); err == nil {
		t.Error("Privilege Rights applied")
	}
	for _, v := range []any{"not base64!", "", 5, base64.StdEncoding.EncodeToString([]byte("no sections"))} {
		if _, err := ReadSecurityPolicy(ctx, &fake{answers: []map[string]any{ok(v)}}, p); err == nil {
			t.Errorf("answer %v read", v)
		}
	}
}

// The read script and the copy scripts/ps-rules.ps1 pins are the same.
func TestSecurityPolicyReadPinned(t *testing.T) {
	rules, err := os.ReadFile("../../../../scripts/ps-rules.ps1")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\$secpolRead = @'\n(.*?)\n'@`).FindSubmatch(rules)
	if m == nil {
		t.Fatal("no $secpolRead in ps-rules.ps1")
	}
	b, err := os.ReadFile("read_security_policy.ps1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimRight(string(b), "\n") != string(m[1]) {
		t.Error("read_security_policy.ps1 and the copy pinned in scripts/ps-rules.ps1 differ")
	}
}
