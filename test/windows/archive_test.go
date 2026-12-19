// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build windowshost

package windowshost

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"io"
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

// putFile writes bytes to a path on the host.
func putFile(t *testing.T, c *ssh.Client, path string, b []byte) {
	t.Helper()
	run(t, c, `param($A) [IO.File]::WriteAllBytes($A.p, [Convert]::FromBase64String($A.b))`, map[string]any{"p": path, "b": base64.StdEncoding.EncodeToString(b)})
}

// rawEntry is one entry of a zip built here, as it's stored: data with the
// size and CRC-32 the zip states, which needn't match it.
type rawEntry struct {
	name       string
	data       []byte
	size       uint64
	crc        uint32
	compressed bool
}

// buildZip builds a zip in Go, where any name goes: .NET's CreateEntry
// refuses some, such as those with < > | ? * or a control character, and a
// real zip can still carry them.
func buildZip(t *testing.T, entries ...rawEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		var f io.Writer
		var err error
		if e.compressed {
			f, err = w.Create(e.name)
		} else {
			f, err = w.CreateRaw(&zip.FileHeader{Name: e.name, Method: zip.Store, CRC32: e.crc, CompressedSize64: uint64(len(e.data)), UncompressedSize64: e.size})
		}
		// A folder entry holds nothing; Go's writer refuses data for one.
		if err == nil && !strings.HasSuffix(e.name, "/") {
			_, err = f.Write(e.data)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// stored is an entry stored as it is, with its true size and CRC-32.
func stored(name string, data []byte) rawEntry {
	return rawEntry{name: name, data: data, size: uint64(len(data)), crc: crc32.ChecksumIEEE(data)}
}

// makeZip puts a zip on the host whose entries have exactly these names,
// each holding its own name as text, compressed.
func makeZip(t *testing.T, c *ssh.Client, path string, names ...string) {
	t.Helper()
	var es []rawEntry
	for _, n := range names {
		es = append(es, rawEntry{name: n, data: []byte(n), compressed: true})
	}
	putFile(t, c, path, buildZip(t, es...))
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
	const (
		dots    = "has an empty, . or .. part"
		drive   = "has a drive letter or names a stream"
		rooted  = "is absolute, or a UNC path"
		device  = "names a device"
		trail   = "ending in a dot or a space"
		control = "has a control character"
		illegal = "has a character Windows does not allow in a name"
	)
	// Each name with the check that must refuse it, so every check is seen
	// to work on its own, not only behind another.
	for i, tc := range []struct{ name, why string }{
		{`..\evil.txt`, dots}, {`../evil.txt`, dots}, {`a/../../evil.txt`, dots}, {`a\b\..\..\..\evil.txt`, dots},
		{`C:\evil.txt`, drive}, {`C:evil.txt`, drive}, {`a:b`, drive}, {`a.txt:stream`, drive},
		{`\evil.txt`, rooted}, {`/evil.txt`, rooted}, {`\\server\share\evil.txt`, rooted},
		{`CON.txt`, device}, {`nul`, device}, {`a/com1.log`, device}, {`LPT9`, device},
		{`a.`, trail}, {`a /b.txt`, trail}, {`a//b.txt`, dots}, {`./a.txt`, dots},
		{"a\x01.txt", control}, {"a\x1f.txt", control}, {"a\t.txt", control}, {"a\x7f.txt", control}, {"a\u0085.txt", control},
		{`a*.txt`, illegal}, {`a?.txt`, illegal}, {`a<b`, illegal}, {`a>b`, illegal}, {`a|b`, illegal}, {`a"b`, illegal},
	} {
		zip := fmt.Sprintf(`%s\bad%d.zip`, dir, i)
		dest := fmt.Sprintf(`%s\out%d\dest`, dir, i)
		makeZip(t, c, zip, "good.txt", "sub/good.txt", tc.name)
		err := windows.ApplyArchive(context.Background(), c, windows.Archive{Src: zip, Dest: dest, Creates: dest + `\good.txt`}, 2*time.Minute)
		// .NET Framework refuses a name with a control character, or one of
		// < > | ", as it reads the zip's entries, before the step's own check
		// sees it; the step fails with "the zip can't be read, so nothing was
		// unpacked". That fails closed too. Every other check must be the one
		// to refuse.
		readerRefused := (tc.why == illegal || tc.why == control) && err != nil && strings.Contains(err.Error(), "the zip can't be read, so nothing was unpacked")
		if err == nil || !strings.Contains(err.Error(), "nothing was unpacked") || !strings.Contains(err.Error(), tc.why) && !readerRefused {
			t.Errorf("%q: %v, want %q", tc.name, err, tc.why)
		}
		if got := entries(t, c, fmt.Sprintf(`%s\out%d`, dir, i)); got != "" {
			t.Errorf("%q: written %q", tc.name, got)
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

// A damaged entry, or one shorter than it says, is refused before its
// rename: the good file already there stays, and so does the absence of
// creates, which is written last.
func TestArchiveRefusesDamage(t *testing.T) {
	c := connect(t)
	dir := tempDir(t, c)
	good := bytes.Repeat([]byte("x"), 5000)
	changed := bytes.Clone(good)
	changed[100] = 'y'
	ok := stored("a.txt", good)
	for i, tc := range []struct {
		name string
		a    rawEntry
		want string
	}{
		// The data changed, but not the CRC-32 the zip states.
		{"a changed byte", rawEntry{name: "a.txt", data: changed, size: 5000, crc: ok.crc}, "doesn't match its CRC-32"},
		// 5,000 bytes, stated as 9,000.
		{"a short entry", rawEntry{name: "a.txt", data: good, size: 9000, crc: ok.crc}, "is 5000 bytes, not the 9000 it says"},
	} {
		zip := fmt.Sprintf(`%s\bad%d.zip`, dir, i)
		dest := fmt.Sprintf(`%s\dest%d`, dir, i)
		putFile(t, c, zip, buildZip(t, stored("done.txt", []byte("done")), tc.a))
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
	putFile(t, c, zip, buildZip(t, stored("done.txt", []byte("done")), ok))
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
