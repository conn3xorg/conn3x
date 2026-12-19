// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestArchiveValidate(t *testing.T) {
	ok := Archive{Src: `C:\dl\a.zip`, Dest: `C:\Tools`, Creates: `C:\Tools\a\a.exe`}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]Archive{
		"relative src":  {Src: `a.zip`, Dest: `C:\Tools`, Creates: `C:\Tools\x`},
		"unc src":       {Src: `\\srv\s\a.zip`, Dest: `C:\Tools`, Creates: `C:\Tools\x`},
		"stream src":    {Src: `C:\dl\a.zip:x`, Dest: `C:\Tools`, Creates: `C:\Tools\x`},
		"relative dest": {Src: `C:\a.zip`, Dest: `Tools`, Creates: `C:\Tools\x`},
		"dotdot dest":   {Src: `C:\a.zip`, Dest: `C:\Tools\..\Windows`, Creates: `C:\Tools\x`},
		"root dest":     {Src: `C:\a.zip`, Dest: `C:\`, Creates: `C:\x`},
		"device dest":   {Src: `C:\a.zip`, Dest: `C:\NUL`, Creates: `C:\x`},
		"no creates":    {Src: `C:\a.zip`, Dest: `C:\Tools`},
		"negative size": {Src: `C:\a.zip`, Dest: `C:\Tools`, Creates: `C:\Tools\x`, MaxSizeMB: -1},
		"negative n":    {Src: `C:\a.zip`, Dest: `C:\Tools`, Creates: `C:\Tools\x`, MaxEntries: -1},
	} {
		if a.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestApplyArchiveSends(t *testing.T) {
	f := &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{"entries": 3}}}}
	if err := ApplyArchive(context.Background(), f, Archive{Src: `C:/dl/a.zip`, Dest: `C:\Tools\`, Creates: `C:\Tools\x`}, time.Minute); err != nil {
		t.Fatal(err)
	}
	a := f.sent[0]["args"].(map[string]any)
	if a["src"] != `C:\dl\a.zip` || a["dest"] != `C:\Tools` || a["max_bytes"] != float64(4096<<20) || a["max_entries"] != float64(100000) {
		t.Errorf("sent %v", a)
	}
	f = &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{}}}}
	if err := ApplyArchive(context.Background(), f, Archive{Src: `C:\a.zip`, Dest: `C:\T`, Creates: `C:\T\x`, MaxSizeMB: 1, MaxEntries: 2}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if a := f.sent[0]["args"].(map[string]any); a["max_bytes"] != float64(1<<20) || a["max_entries"] != float64(2) {
		t.Errorf("sent %v", a)
	}
	if err := ApplyArchive(context.Background(), &fake{}, Archive{Src: `a.zip`}, time.Minute); err == nil {
		t.Error("an invalid archive reached the host")
	}
	for kind, want := range map[string]bool{"missing": false, "file": true, "directory": true, "link": true} {
		f = &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{"kind": kind}}}}
		if got, err := ArchiveInSync(context.Background(), f, Archive{Creates: `C:\T\x`}); err != nil || got != want {
			t.Errorf("%s: %v, %v", kind, got, err)
		}
	}
}

// What only a Windows host can run, pinned as text: the checks on every
// entry, made before anything is written, and the writes that never follow
// a link. test/windows runs them against real zips.
func TestArchiveScriptPinned(t *testing.T) {
	body := script("apply_archive.ps1").Body
	for _, want := range []string{
		// Each kind of name that could land elsewhere.
		`$n = $name.Replace('/', '\')`,
		`elseif ($n -match '[\x00-\x1f\x7f]') { $why = 'has a control character' }`,
		`elseif ($n.StartsWith('\')) { $why = 'is absolute, or a UNC path' }`,
		`elseif ($n.Contains(':')) { $why = 'has a drive letter or names a stream' }`,
		`elseif ($n -match '[<>"|?*]')`,
		`if ($s -eq '' -or $s -eq '.' -or $s -eq '..')`,
		`if ($s -match '[ .]$')`,
		`if ($s -match '^(?i:con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³])( *\..*)?$')`,
		`$full = [IO.Path]::GetFullPath([IO.Path]::Combine($dest, $n))`,
		`if (-not $full.StartsWith($dest + '\', [StringComparison]::OrdinalIgnoreCase)) { $why = 'lands outside dest' }`,
		// The caps, the declared ones before writing and the real ones while.
		`if ($entries.Count -gt [int]$A.max_entries)`,
		`if ($total -gt $max) { throw`,
		`if ($mine -gt $x.entry.Length -or $written -gt $max) { throw`,
		// Folders opened from the one above, never through a link.
		"Lock-Folders $dest -Create",
		`$h = [Conn3xFs]::OpenIn($p, $rel.Substring($i + 1), 0x20081, 3, $(if ($Create) { 3 } else { 1 }), 1, $null)`,
		`Assert-NotLink "$dest\$rel" $info`,
		// Files into a temp file in the held folder, renamed over the name.
		`[Conn3xFs]::OpenIn($p, '.conn3x-' + [guid]::NewGuid().ToString('N') + '.tmp', 0x17019F, 0, 2, 0x42, $null)`,
		`[Conn3xFs]::RenameTo($th, $x.leaf)`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("apply_archive.ps1 lacks %s", want)
		}
	}
	// Every entry is checked before the first write.
	// Every name is checked before dest is made, and every entry before the first write.
	check, lock, write := strings.Index(body, "[void]$names.Add((Test-EntryName $e.FullName))"), strings.Index(body, "Lock-Folders $dest -Create"), strings.Index(body, "$p = Get-Folder $x.up -Create")
	if check < 0 || lock < 0 || write < 0 || check > lock || lock > write {
		t.Error("something can be written before every entry is checked")
	}
	for _, bad := range []string{"ExtractToDirectory", "Expand-Archive", "ExtractToFile", "[IO.File]::Create", "[IO.File]::WriteAll"} {
		if strings.Contains(body, bad) {
			t.Errorf("apply_archive.ps1 uses %s", bad)
		}
	}
}
