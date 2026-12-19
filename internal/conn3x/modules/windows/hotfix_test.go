// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestHotfixValidate(t *testing.T) {
	for name, h := range map[string]Hotfix{
		"url":     {KB: "KB5034439", URL: "https://catalog.s.download.windowsupdate.com/x.msu", SHA256: goodSum},
		"source":  {KB: "KB123456", Source: `C:\kb\x.msu`, SHA256: strings.ToUpper(goodSum)},
		"absent":  {KB: "KB12345678", Absent: true},
		"max cap": {KB: "KB5034439", Source: `C:\x.msu`, SHA256: goodSum, MaxSizeMB: 1 << 20},
	} {
		if err := h.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, h := range map[string]Hotfix{
		"lower kb":     {KB: "kb5034439", Absent: true},
		"short kb":     {KB: "KB12345", Absent: true},
		"long kb":      {KB: "KB123456789", Absent: true},
		"no prefix":    {KB: "5034439", Absent: true},
		"kb wildcard":  {KB: "KB50*", Absent: true},
		"kb padded":    {KB: " KB5034439", Absent: true},
		"kb newline":   {KB: "KB5034439\n", Absent: true},
		"neither":      {KB: "KB5034439", SHA256: goodSum},
		"both":         {KB: "KB5034439", URL: "https://e/x.msu", Source: `C:\x.msu`, SHA256: goodSum},
		"no sha":       {KB: "KB5034439", URL: "https://e/x.msu"},
		"http":         {KB: "KB5034439", URL: "http://e/x.msu", SHA256: goodSum},
		"unc":          {KB: "KB5034439", Source: `\\s\x.msu`, SHA256: goodSum},
		"negative cap": {KB: "KB5034439", Source: `C:\x.msu`, SHA256: goodSum, MaxSizeMB: -1},
		"huge cap":     {KB: "KB5034439", Source: `C:\x.msu`, SHA256: goodSum, MaxSizeMB: 1<<20 + 1},
	} {
		if h.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A KB is found only as itself: never as the start of a longer number,
// nor inside a longer word.
func TestHasKB(t *testing.T) {
	for name, want := range map[string]bool{
		"Package_for_KB5034439~31bf3856ad364e35~amd64~~20348.2227.1.6": true,
		"package_for_kb5034439~31bf3856ad364e35~amd64~~10.0.1.0":       true,
		"KB5034439":                          true,
		"Package_for_KB50344390~x":           false,
		"Package_for_KB503443~x":             false,
		"Package_for_XKB5034439~x":           false,
		"Package_for_KB5034439":              true,
		"Package_for_KB50344391_KB5034439~x": true,
		"Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.2227.1.6": false,
		"":   false,
		"KB": false,
	} {
		if got := hasKB(name, "KB5034439"); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
	if hasKB("Package_for_KB1234567~x", "KB123456") || !hasKB("Package_for_KB123456~x", "KB123456") {
		t.Error("KB123456 matched KB1234567, or missed itself")
	}
}

func TestHotfixState(t *testing.T) {
	raw := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	for name, c := range map[string]struct {
		in   any
		want HotfixState
	}{
		"qfe only":   {map[string]any{"hotfixes": []string{"KB1111111", "kb5034439 "}, "packages": []any{}}, HotfixState{Installed: true}},
		"qfe prefix": {map[string]any{"hotfixes": []string{"KB50344390"}}, HotfixState{}},
		"package": {map[string]any{"packages": []any{
			map[string]any{"name": "Package_for_KB5034439~31bf3856ad364e35~amd64~~1.0", "state": "Installed"},
			map[string]any{"name": "Package_for_KB50344390~31bf3856ad364e35~amd64~~1.0", "state": "Installed"},
		}}, HotfixState{Installed: true, Packages: []string{"Package_for_KB5034439~31bf3856ad364e35~amd64~~1.0"}}},
		"pending": {map[string]any{"packages": []any{map[string]any{"name": "Package_for_KB5034439~x", "state": "InstallPending"}}}, HotfixState{Installed: true, Pending: true, Packages: []string{"Package_for_KB5034439~x"}}},
		"staged":  {map[string]any{"packages": []any{map[string]any{"name": "Package_for_KB5034439~x", "state": "Staged"}, map[string]any{"name": "Package_for_KB5034439~y", "state": "Superseded"}}}, HotfixState{}},
		// A name DISM wouldn't give is never sent back to remove.
		"odd name": {map[string]any{"packages": []any{map[string]any{"name": "Package_for_KB5034439 /x", "state": "Installed"}}}, HotfixState{}},
		"nothing":  {map[string]any{}, HotfixState{}},
	} {
		got, err := hotfixState("KB5034439", raw(c.in))
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if _, err := hotfixState("KB5034439", json.RawMessage(`[]`)); err == nil {
		t.Error("a malformed answer was read")
	}
}

func TestApplyHotfixSends(t *testing.T) {
	f := &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{"restart": true}}}}
	restart, err := ApplyHotfix(context.Background(), f, Hotfix{KB: "KB5034439", URL: "https://e/x.msu", SHA256: strings.ToUpper(goodSum), MaxSizeMB: 10}, 10*time.Minute)
	if err != nil || !restart {
		t.Fatalf("%v, %v", restart, err)
	}
	a := f.sent[0]["args"].(map[string]any)
	if a["present"] != true || a["kb"] != "KB5034439" || a["url"] != "https://e/x.msu" || a["sha256"] != goodSum || a["max_bytes"] != float64(10<<20) || a["wait_ms"] != float64(9*60*1000) {
		t.Errorf("sent %v", a)
	}
	// Removal names the packages the host listed for the KB, and only those.
	f = &fake{answers: []map[string]any{
		{"ok": true, "value": map[string]any{"packages": []any{
			map[string]any{"name": "Package_for_KB5034439~a~amd64~~1.0", "state": "Installed"},
			map[string]any{"name": "Package_for_KB50344399~a~amd64~~1.0", "state": "Installed"},
		}}},
		{"ok": true, "value": map[string]any{"restart": false}},
	}}
	if _, err := ApplyHotfix(context.Background(), f, Hotfix{KB: "KB5034439", Absent: true}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if r := f.sent[0]["args"].(map[string]any); r["kb"] != "KB5034439" {
		t.Errorf("read %v", r)
	}
	if a := f.sent[1]["args"].(map[string]any); a["present"] != false || !reflect.DeepEqual(a["packages"], []any{"Package_for_KB5034439~a~amd64~~1.0"}) || a["url"] != nil {
		t.Errorf("sent %v", a)
	}
	// Listed only by Win32_QuickFixEngineering: nothing to name, so refused.
	f = &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{"hotfixes": []string{"KB5034439"}}}}}
	if _, err := ApplyHotfix(context.Background(), f, Hotfix{KB: "KB5034439", Absent: true}, time.Minute); err == nil || !strings.Contains(err.Error(), "RollupFix") || len(f.sent) != 1 {
		t.Errorf("no package to remove: %v", err)
	}
	// Not installed: nothing to remove.
	f = &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{}}}}
	if _, err := ApplyHotfix(context.Background(), f, Hotfix{KB: "KB5034439", Absent: true}, time.Minute); err != nil || len(f.sent) != 1 {
		t.Errorf("%v, sent %d", err, len(f.sent))
	}
	if _, err := ApplyHotfix(context.Background(), &fake{}, Hotfix{KB: "KB1"}, time.Minute); err == nil {
		t.Error("an invalid hotfix reached the host")
	}
	if _, err := ReadHotfix(context.Background(), &fake{}, "KB1*"); err == nil {
		t.Error("an invalid kb was read")
	}
}

// What only a Windows host can run, pinned as text.
func TestHotfixScriptsPinned(t *testing.T) {
	read := script("read_hotfix.ps1").Body
	for _, want := range []string{
		"Get-CimInstance -ClassName Win32_QuickFixEngineering",
		"Get-WindowsPackage -Online | Where-Object { $_.PackageName -like ('*' + $A.kb + '*') }",
	} {
		if !strings.Contains(read, want) {
			t.Errorf("read_hotfix.ps1 lacks %s", want)
		}
	}
	body := script("apply_hotfix.ps1").Body
	for _, want := range []string{
		// Staged as windows_package stages: a new admin-only folder, the hash
		// on the held handle, before anything else runs.
		"$code = Invoke-Staged '.msu' $true 'hotfix' {",
		"$sub = [Conn3xFs]::OpenIn($pkgs, $name, 0x20081, 3, 2, 1, $own.GetSecurityDescriptorBinaryForm())",
		`if ($sum -ne $A.sha256) { throw "the $what's SHA-256 is $sum`,
		// The cabinet's own list, checked before expand writes anything.
		"if ($br.ReadUInt32() -ne 0x4643534D) { throw",
		"$fs.Position = 16",
		"$fs.Position = 28",
		"[void]$br.ReadBytes(16)",
		"if (-not (Test-PlainName $n)) { throw",
		"if (-not (($o -ge 0x61 -and $o -le 0x7A) -or ($o -ge 0x41 -and $o -le 0x5A) -or ($o -ge 0x30 -and $o -le 0x39) -or $o -eq 0x2E -or $o -eq 0x5F -or $o -eq 0x2D)) { return $false }",
		"$x = Invoke-Program (Join-Path $env:WINDIR 'System32\\expand.exe') ('-F:* \"' + $file + '\" \"' + $here + '\"')",
		"if ($x -ne 0) { throw",
		"if ($names -notcontains $m) { throw",
		// The KB the .msu says it is.
		"if ($k.Trim() -eq 'KB Article Number' -and $v)",
		"if ($kb -ne $A.kb) { throw",
		// Only .cab files the .xml names, that the .msu held, never the metadata.
		"$settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit",
		"$settings.XmlResolver = $null",
		"if (-not $plain -or $cab -eq 'WSUSSCAN.cab' -or $made -notcontains $cab -or $cabs -contains $cab) {",
		"if (-not $cabs.Count) { throw",
		"Invoke-Program $dism ('/Online /Add-Package /NoRestart /Quiet' +",
		"Invoke-Program $dism ('/Online /Remove-Package /NoRestart /Quiet' +",
		// Through the job-object runner, with a deadline.
		"CreateProcessW(exe, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x4 | 0x8, IntPtr.Zero, null, ref si, out pi)",
		"if (-not $script:job.Wait((Get-Left))) {",
		// Exit codes and the reboot key windows_package writes.
		"$restart = $code -eq 3010",
		"if ($code -eq -2146498530) { throw",
		`if ($code -ne 0 -and -not $restart) { throw ("dism.exe exited with 0x{0:X8}" -f $code) }`,
		"if ($restart) { Set-RebootPending }",
		"$k = $parent.CreateSubKey('RebootRequired', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::Volatile)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("apply_hotfix.ps1 lacks %s", want)
		}
	}
	// The cabinet's names are checked before expand runs, and the hash
	// before both.
	order := []string{"if ($sum -ne $A.sha256) { throw", "if (-not (Test-PlainName $n)) { throw", "$x = Invoke-Program", "Invoke-Program $dism ('/Online /Add-Package"}
	for i := 1; i < len(order); i++ {
		if a, b := strings.Index(body, order[i-1]), strings.Index(body, order[i]); a < 0 || b < 0 || a > b {
			t.Errorf("%q doesn't come before %q", order[i-1], order[i])
		}
	}
	for _, bad := range []string{"wusa", "cmd.exe /c", "cmd /c", "Add-WindowsPackage", "Expand-Archive", "Invoke-Expression"} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(bad)) {
			t.Errorf("apply_hotfix.ps1 uses %s", bad)
		}
	}
}
