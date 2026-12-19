// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build windowshost

package windowshost

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// ripgrep 14.1.1's Windows zip, about 2 MiB, with its published SHA-256.
const (
	ripgrepZipURL = "https://github.com/BurntSushi/ripgrep/releases/download/14.1.1/ripgrep-14.1.1-x86_64-pc-windows-msvc.zip"
	ripgrepZipSum = "d0f534024c42afd6cb4d38907c25cd2b249b79bbe6cc1dbee8e3e37c2b6e25a1"
)

// makeZip builds a zip on the host whose entries have exactly these names,
// each holding its own name as text.
func makeZip(t *testing.T, c *ssh.Client, path string, names ...string) {
	t.Helper()
	run(t, c, `param($A)
Add-Type -AssemblyName System.IO.Compression
$f = [IO.File]::Open($A.p, 'CreateNew', 'ReadWrite', 'None')
$z = New-Object IO.Compression.ZipArchive($f, [IO.Compression.ZipArchiveMode]::Create)
foreach ($n in $A.names) {
  $w = New-Object IO.StreamWriter($z.CreateEntry($n).Open())
  $w.Write($n)
  $w.Dispose()
}
$z.Dispose()
$f.Dispose()`, map[string]any{"p": path, "names": names})
}

// entries lists everything under a folder, as relative paths.
func entries(t *testing.T, c *ssh.Client, dir string) string {
	t.Helper()
	return strings.TrimSpace(run(t, c, `param($A) if ([IO.Directory]::Exists($A.d)) { @(Get-ChildItem -LiteralPath $A.d -Recurse -Force | ForEach-Object { $_.FullName.Substring($A.d.Length) } | Sort-Object) -join ',' }`, map[string]any{"d": dir}).Text)
}

// A release zip, downloaded and unpacked by the binary, then in sync.
func TestArchiveFlow(t *testing.T) {
	f := newFlow(t)
	c := connect(t)
	dir := tempDir(t, c)
	dest := dir + `\tools`
	f.cycle(fmt.Sprintf(`step "rg_zip" {
    windows_download {
      url    = %q
      dest   = %q
      sha256 = %q
    }
  }
  step "rg" {
    windows_archive {
      src     = %q
      dest    = %q
      creates = %q
    }
  }`, ripgrepZipURL, dir+`\rg.zip`, ripgrepZipSum, dir+`\rg.zip`, dest, dest+`\ripgrep-14.1.1-x86_64-pc-windows-msvc\rg.exe`), func() {
		run(t, c, `param($A) Remove-Item -LiteralPath $A.p -Recurse -Force`, map[string]any{"p": dest})
	})
	if got := strings.TrimSpace(run(t, c, `param($A) & $A.p --version | Select-Object -First 1`, map[string]any{"p": dest + `\ripgrep-14.1.1-x86_64-pc-windows-msvc\rg.exe`}).Text); !strings.HasPrefix(got, "ripgrep 14.1.1") {
		t.Errorf("rg --version: %q", got)
	}
}

// Every name that could land outside dest is refused before anything is
// written, even the good entries beside it, and before dest is made.
func TestArchiveRefusesEscapes(t *testing.T) {
	c := connect(t)
	dir := tempDir(t, c)
	for i, bad := range []string{
		`..\evil.txt`, `../evil.txt`, `a/../../evil.txt`, `a\b\..\..\..\evil.txt`, `C:\evil.txt`, `C:evil.txt`, `\evil.txt`, `/evil.txt`,
		`\\server\share\evil.txt`, `a:b`, `a.txt:stream`, `CON.txt`, `nul`, `a/com1.log`, `LPT9`, `a.`, `a /b.txt`, `a//b.txt`, `./a.txt`, "a\x01.txt", `a*.txt`,
	} {
		zip := fmt.Sprintf(`%s\bad%d.zip`, dir, i)
		dest := fmt.Sprintf(`%s\out%d\dest`, dir, i)
		makeZip(t, c, zip, "good.txt", "sub/good.txt", bad)
		err := windows.ApplyArchive(context.Background(), c, windows.Archive{Src: zip, Dest: dest, Creates: dest + `\good.txt`}, 2*time.Minute)
		if err == nil || !strings.Contains(err.Error(), "nothing was unpacked") {
			t.Errorf("%q: %v", bad, err)
		}
		if got := entries(t, c, fmt.Sprintf(`%s\out%d`, dir, i)); got != "" {
			t.Errorf("%q: written %q", bad, got)
		}
	}
	if got := strings.TrimSpace(run(t, c, `param($A) @(Get-ChildItem -LiteralPath $A.d -Recurse -Force -Filter 'evil*').Count`, map[string]any{"d": dir}).Text); got != "0" {
		t.Errorf("%s evil files were written", got)
	}
}

// A junction inside dest, or dest itself one, is refused, and nothing goes
// where it points.
func TestArchiveRefusesJunctions(t *testing.T) {
	c := connect(t)
	dir := tempDir(t, c)
	target := dir + `\target`
	zip := dir + `\a.zip`
	makeZip(t, c, zip, "good.txt", "sub/x.txt")
	run(t, c, `param($A) [void][IO.Directory]::CreateDirectory($A.t); [void][IO.Directory]::CreateDirectory($A.d); New-Item -ItemType Junction -Path ($A.d + '\sub') -Value $A.t | Out-Null; New-Item -ItemType Junction -Path $A.j -Value $A.t | Out-Null`,
		map[string]any{"t": target, "d": dir + `\dest`, "j": dir + `\jdest`})
	for _, dest := range []string{dir + `\dest`, dir + `\jdest`} {
		err := windows.ApplyArchive(context.Background(), c, windows.Archive{Src: zip, Dest: dest, Creates: dest + `\good.txt`}, 2*time.Minute)
		if err == nil || !strings.Contains(err.Error(), "link or junction") {
			t.Errorf("%s: %v", dest, err)
		}
	}
	if got := entries(t, c, target); got != "" {
		t.Errorf("written through a junction: %q", got)
	}
	if got := entries(t, c, dir+`\dest`); got != `\sub` {
		t.Errorf("dest has %q", got)
	}
}

// A good zip unpacks into dest, over a file already there, and caps hold.
func TestArchiveUnpacksAndCaps(t *testing.T) {
	c := connect(t)
	dir := tempDir(t, c)
	zip := dir + `\a.zip`
	dest := dir + `\dest`
	makeZip(t, c, zip, "a.txt", "sub/", "sub/b.txt", `sub\deeper\c.txt`)
	run(t, c, `param($A) [void][IO.Directory]::CreateDirectory($A.d); [IO.File]::WriteAllText($A.d + '\a.txt', 'old')`, map[string]any{"d": dest})
	a := windows.Archive{Src: zip, Dest: dest, Creates: dest + `\a.txt`}
	if err := windows.ApplyArchive(context.Background(), c, a, 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := entries(t, c, dest); got != `\a.txt,\sub,\sub\b.txt,\sub\deeper,\sub\deeper\c.txt` {
		t.Errorf("dest has %q", got)
	}
	if got := strings.TrimSpace(run(t, c, `param($A) [IO.File]::ReadAllText($A.p)`, map[string]any{"p": dest + `\a.txt`}).Text); got != "a.txt" {
		t.Errorf("a.txt is %q, not overwritten", got)
	}
	a.MaxEntries = 3
	if err := windows.ApplyArchive(context.Background(), c, a, 2*time.Minute); err == nil || !strings.Contains(err.Error(), "max_entries") {
		t.Errorf("over max_entries: %v", err)
	}
}

// storedZip builds a zip whose entries are stored, not compressed, so a test
// can change their bytes: done.txt, then a.txt of 5,000 x's.
func storedZip(t *testing.T, c *ssh.Client, path string) {
	t.Helper()
	run(t, c, `param($A)
Add-Type -AssemblyName System.IO.Compression
$f = [IO.File]::Open($A.p, 'CreateNew', 'ReadWrite', 'None')
$z = New-Object IO.Compression.ZipArchive($f, [IO.Compression.ZipArchiveMode]::Create)
foreach ($e in @(@('done.txt', 'done'), @('a.txt', ('x' * 5000)))) {
  $w = New-Object IO.StreamWriter($z.CreateEntry($e[0], [IO.Compression.CompressionLevel]::NoCompression).Open())
  $w.Write($e[1])
  $w.Dispose()
}
$z.Dispose()
$f.Dispose()`, map[string]any{"p": path})
}

// patchZip changes a.txt in a stored zip: with flip, one byte of its data;
// otherwise its stated size, to 9,000, in both headers.
func patchZip(t *testing.T, c *ssh.Client, path string, flip bool) {
	t.Helper()
	run(t, c, `param($A)
$b = [IO.File]::ReadAllBytes($A.p)
$name = [Text.Encoding]::ASCII.GetBytes('a.txt')
for ($i = 0; $i -lt $b.Length - 46; $i++) {
  $local = [BitConverter]::ToUInt32($b, $i) -eq 0x04034b50
  $central = [BitConverter]::ToUInt32($b, $i) -eq 0x02014b50
  if (-not ($local -or $central)) { continue }
  $at = if ($local) { 30 } else { 46 }
  $n = [BitConverter]::ToUInt16($b, $i + $(if ($local) { 26 } else { 28 }))
  if ([Text.Encoding]::ASCII.GetString($b, $i + $at, $n) -ne 'a.txt') { continue }
  if ($A.flip) {
    if ($local) { $b[$i + 30 + $n + [BitConverter]::ToUInt16($b, $i + 28) + 100] = [byte][char]'y' }
  } else {
    [BitConverter]::GetBytes([uint32]9000).CopyTo($b, $i + $(if ($local) { 22 } else { 24 }))
  }
}
[IO.File]::WriteAllBytes($A.p, $b)`, map[string]any{"p": path, "flip": flip})
}

// A damaged entry, or one shorter than it says, is refused before its
// rename: the good file already there stays, and so does the absence of
// creates, which is written last.
func TestArchiveRefusesDamage(t *testing.T) {
	c := connect(t)
	dir := tempDir(t, c)
	for _, tc := range []struct {
		name string
		flip bool
		want string
	}{{"a changed byte", true, "doesn't match its CRC-32"}, {"a short entry", false, "is 5000 bytes, not the 9000 it says"}} {
		zip := fmt.Sprintf(`%s\%v.zip`, dir, tc.flip)
		dest := fmt.Sprintf(`%s\dest%v`, dir, tc.flip)
		storedZip(t, c, zip)
		patchZip(t, c, zip, tc.flip)
		run(t, c, `param($A) [void][IO.Directory]::CreateDirectory($A.d); [IO.File]::WriteAllText($A.d + '\a.txt', 'good')`, map[string]any{"d": dest})
		err := windows.ApplyArchive(context.Background(), c, windows.Archive{Src: zip, Dest: dest, Creates: dest + `\done.txt`}, 2*time.Minute)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if got := strings.TrimSpace(run(t, c, `param($A) [IO.File]::ReadAllText($A.p)`, map[string]any{"p": dest + `\a.txt`}).Text); got != "good" {
			t.Errorf("%s: a.txt became %q", tc.name, got)
		}
		if got := entries(t, c, dest); got != `\a.txt` {
			t.Errorf("%s: dest has %q", tc.name, got)
		}
	}
	// Unchanged, the same zip unpacks.
	zip := dir + `\ok.zip`
	storedZip(t, c, zip)
	if err := windows.ApplyArchive(context.Background(), c, windows.Archive{Src: zip, Dest: dir + `\ok`, Creates: dir + `\ok\done.txt`}, 2*time.Minute); err != nil {
		t.Errorf("an undamaged zip: %v", err)
	}
}

// With sha256 set, a zip with another hash is refused before anything,
// dest included, is made.
func TestArchiveSHA256(t *testing.T) {
	c := connect(t)
	dir := tempDir(t, c)
	zip := dir + `\a.zip`
	makeZip(t, c, zip, "a.txt")
	sum := strings.TrimSpace(run(t, c, `param($A) (Get-FileHash -LiteralPath $A.p -Algorithm SHA256).Hash`, map[string]any{"p": zip}).Text)
	a := windows.Archive{Src: zip, Dest: dir + `\out\dest`, Creates: dir + `\out\dest\a.txt`, SHA256: strings.Repeat("0", 64)}
	if err := windows.ApplyArchive(context.Background(), c, a, 2*time.Minute); err == nil || !strings.Contains(err.Error(), "SHA-256 is "+strings.ToLower(sum)) {
		t.Errorf("a wrong sha256: %v", err)
	}
	if got := entries(t, c, dir+`\out`); got != "" {
		t.Errorf("written %q", got)
	}
	a.SHA256 = sum
	if err := windows.ApplyArchive(context.Background(), c, a, 2*time.Minute); err != nil {
		t.Errorf("the right sha256: %v", err)
	}
}
