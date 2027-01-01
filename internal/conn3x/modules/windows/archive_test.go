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
	ok := Archive{Src: `C:\dl\a.zip`, Dest: `C:\Tools`, Creates: `C:\Tools\a\a.exe`, SHA256: strings.Repeat("A", 64), MaxSizeMB: 1 << 30, MaxEntries: 1<<31 - 1}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	// A short name is refused, saying to use the long one.
	if err := (Archive{Src: `C:\a.zip`, Dest: `C:\LONGFO~1\out`, Creates: `C:\x`}).Validate(); err == nil || !strings.Contains(err.Error(), "Use the long name") {
		t.Errorf("8.3 dest: %v", err)
	}
	// hugeN is one past maxArchiveEntries, as an int at run time: no int
	// holds it on a 32-bit build, where it wraps negative and still fails.
	hugeN := int64(maxArchiveEntries) + 1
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
		"huge size":     {Src: `C:\a.zip`, Dest: `C:\Tools`, Creates: `C:\Tools\x`, MaxSizeMB: 1<<30 + 1},
		"huge n":        {Src: `C:\a.zip`, Dest: `C:\Tools`, Creates: `C:\Tools\x`, MaxEntries: int(hugeN)},
		"short sha":     {Src: `C:\a.zip`, Dest: `C:\Tools`, Creates: `C:\Tools\x`, SHA256: "abc"},
		"8.3 dest":      {Src: `C:\a.zip`, Dest: `C:\LONGFO~1\out`, Creates: `C:\Tools\x`},
	} {
		if a.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestApplyArchiveSends(t *testing.T) {
	f := &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{"entries": 3}}}}
	if err := ApplyArchive(context.Background(), f, Archive{Src: `C:/dl/a.zip`, Dest: `C:\Tools\`, Creates: `C:/Tools/x`, SHA256: strings.Repeat("AB", 32)}, time.Minute); err != nil {
		t.Fatal(err)
	}
	a := f.sent[0]["args"].(map[string]any)
	if a["src"] != `C:\dl\a.zip` || a["dest"] != `C:\Tools` || a["creates"] != `C:\Tools\x` || a["sha256"] != strings.Repeat("ab", 32) || a["max_bytes"] != float64(4096<<20) || a["max_entries"] != float64(100000) {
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
	f = &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{"kind": "missing", "link_on_way": `C:\T`}}}}
	if _, err := ArchiveInSync(context.Background(), f, Archive{Creates: `C:\T\x`}); err == nil || !strings.Contains(err.Error(), `link or junction on the way to it, at C:\T`) {
		t.Errorf("a link on the way: %v", err)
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
		`if ($c -lt 0x20 -or ($c -ge 0x7F -and $c -le 0x9F)) { $control = $true; break }`,
		`elseif ($control) { $why = 'has a control character' }`,
		`elseif ($n.StartsWith('\')) { $why = 'is absolute, or a UNC path' }`,
		`elseif ($n.Contains(':')) { $why = 'has a drive letter or names a stream' }`,
		`elseif ($n.IndexOfAny([char[]]@('<', '>', '"', '|', '?', '*')) -ge 0)`,
		`if ($s -eq '' -or $s -eq '.' -or $s -eq '..')`,
		`if ($s.EndsWith(' ') -or $s.EndsWith('.'))`,
		`if ($s -match '^(?i:con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³])( *\..*)?$')`,
		`$full = [IO.Path]::GetFullPath([IO.Path]::Combine($dest, $n))`,
		`if (-not $full.StartsWith($dest + '\', [StringComparison]::OrdinalIgnoreCase)) { $why = 'lands outside dest' }`,
		// The caps, the declared ones before writing and the real ones while.
		"try { $entries = $zip.get_Entries() } catch { throw \"the zip can't be read, so nothing was unpacked: $($_.Exception.Message)\" }",
		`if ($null -eq $entries) { throw "the zip can't be read, so nothing was unpacked" }`,
		`if ($entries.Count -gt [int]$A.max_entries)`,
		`if ($total -gt $max) { throw`,
		`$n = [Conn3xZip]::Copy($s, $out, [Math]::Min($x.entry.Length, $max - $written), [ref]$crc)`,
		`if (n + r > most) { crc = 0; return most + 1; }`,
		`c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;`,
		`for (int i = 0; i < r; i++) c = table[(c ^ buf[i]) & 0xFF] ^ (c >> 8);`,
		`crc = c ^ 0xFFFFFFFFu;`,
		`if ($n -gt $x.entry.Length -or $written -gt $max) { throw`,
		`if ($n -ne $x.entry.Length) { throw`,
		`$crcField = [IO.Compression.ZipArchiveEntry].GetField('_crc32', [Reflection.BindingFlags]'NonPublic,Instance')`,
		`if (-not $crcField) { throw`,
		`if ($crc -ne [uint32]$crcField.GetValue($x.entry)) { throw`,
		// The 8.3 dest, the zip's hash on the held handle, and creates last.
		`if ([IO.Path]::GetFullPath($dest) -cne $dest) { throw`,
		`$in = [IO.File]::Open([string]$A.src, 'Open', 'Read', 'Read')`,
		`if ($sum -ne $A.sha256) { throw`,
		`$last = @($plan | Where-Object { -not $_.dir -and [string]::Equals("$dest\$($_.rel)", [string]$A.creates, [StringComparison]::OrdinalIgnoreCase) })`,
		`$plan = @($plan | Where-Object { $last -notcontains $_ }) + $last`,
		`$folders = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)`,
		// Folders opened from the one above, never through a link.
		"Lock-Folders $dest -Create",
		`$h = [Conn3xFs]::OpenIn($p, $rel.Substring($i + 1), 0x20081, 3, $(if ($Create) { 3 } else { 1 }), 1, $null)`,
		`Assert-NotLink "$dest\$rel" $info`,
		// Files into a temp file in the held folder, renamed over the name.
		`[Conn3xFs]::OpenIn($p, '.conn3x-' + [guid]::NewGuid().ToString('N') + '.tmp', 0x17019F, 0, 2, 0x40, $null)`,
		`[Conn3xFs]::RenameTo($th, $x.leaf)`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("apply_archive.ps1 lacks %s", want)
		}
	}
	// The size, length and CRC checks all come before the rename, and the
	// hash before the zip is read.
	rename := strings.Index(body, "[Conn3xFs]::RenameTo($th, $x.leaf)")
	for _, check := range []string{"if ($n -ne $x.entry.Length) { throw", "if ($crc -ne [uint32]$crcField.GetValue($x.entry)) { throw"} {
		if i := strings.Index(body, check); i < 0 || i > rename {
			t.Errorf("%s comes after the rename", check)
		}
	}
	if strings.Index(body, "if ($sum -ne $A.sha256) { throw") > strings.Index(body, "$zip = New-Object IO.Compression.ZipArchive") {
		t.Error("the zip is read before its hash is checked")
	}
	if strings.Contains(body, "$out.Flush($true)") {
		t.Error("each file is flushed to disk")
	}
	// Every entry is checked before the first write.
	// PowerShell swallows a property getter's exception into $null, which
	// here would read as a zip with no entries.
	if strings.Contains(body, "$zip.Entries") {
		t.Error("apply_archive.ps1 reads $zip.Entries as a property")
	}
	if i, lock := strings.Index(body, "if ($null -eq $entries) { throw"), strings.Index(body, "Lock-Folders $dest -Create"); i < 0 || i > lock {
		t.Error("the zip's entries aren't read before dest is made")
	}
	// Every name is checked before dest is made, and every entry before the first write.
	check, lock, write := strings.Index(body, "[void]$names.Add((Test-EntryName $e.FullName))"), strings.Index(body, "Lock-Folders $dest -Create"), strings.Index(body, "$p = Get-Folder $x.up -Create")
	if check < 0 || lock < 0 || write < 0 || check > lock || lock > write {
		t.Error("something can be written before every entry is checked")
	}
	// A character-class regex through -match ignored case and missed U+0001.
	for _, re := range []string{`'[\x00-\x1f\x7f]'`, `'[<>"|?*]'`, `'[ .]$'`} {
		if strings.Contains(body, re) {
			t.Errorf("apply_archive.ps1 matches %s with a regex", re)
		}
	}
	for _, bad := range []string{"ExtractToDirectory", "Expand-Archive", "ExtractToFile", "[IO.File]::Create", "[IO.File]::WriteAll"} {
		if strings.Contains(body, bad) {
			t.Errorf("apply_archive.ps1 uses %s", bad)
		}
	}
}
