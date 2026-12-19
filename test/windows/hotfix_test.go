// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build windowshost

package windowshost

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// A KB the runner certainly has, from its own hotfix list, reads as
// installed; one nobody has released doesn't.
func TestHotfixReads(t *testing.T) {
	c := connect(t)
	ctx := context.Background()
	var kb string
	for _, id := range strings.Fields(run(t, c, `Get-CimInstance -ClassName Win32_QuickFixEngineering | ForEach-Object { $_.HotFixID }`, nil).Text) {
		if regexp.MustCompile(`^KB[0-9]{6,8}$`).MatchString(id) {
			kb = id
			break
		}
	}
	if kb == "" {
		t.Fatal("the runner lists no hotfix")
	}
	s, err := windows.ReadHotfix(ctx, c, kb, nil)
	if err != nil || !s.Installed {
		t.Errorf("%s: %+v, %v", kb, s, err)
	}
	t.Logf("%s reads as %+v", kb, s)
	if s, err := windows.ReadHotfix(ctx, c, "KB19999999", nil); err != nil || s.Installed || len(s.Packages) != 0 {
		t.Errorf("KB19999999: %+v, %v", s, err)
	}
}

// A file with the wrong SHA-256 is never expanded, and one that isn't an
// .msu at all is refused before expand.exe runs. Either way the staging
// folder is left empty.
func TestHotfixRefuses(t *testing.T) {
	c := connect(t)
	ctx := context.Background()
	dir := tempDir(t, c)
	src := dir + `\not-an.msu`
	sum := strings.TrimSpace(run(t, c, `param($A) [IO.File]::WriteAllText($A.p, 'not a cabinet'); (Get-FileHash -LiteralPath $A.p -Algorithm SHA256).Hash.ToLowerInvariant()`, map[string]any{"p": src}).Text)
	staged := func() string {
		t.Helper()
		return strings.TrimSpace(run(t, c, `$d = Join-Path $env:ProgramData 'Conn3x\packages'; if ([IO.Directory]::Exists($d)) { @(Get-ChildItem -LiteralPath $d -Force).Count } else { 0 }`, nil).Text)
	}
	for _, tc := range []struct{ name, sha, want string }{
		{"a wrong SHA-256", strings.Repeat("0", 64), "the hotfix's SHA-256 is " + sum},
		{"not a cabinet", sum, "the .msu isn't a cabinet"},
	} {
		_, _, err := windows.ApplyHotfix(ctx, c, windows.Hotfix{KB: "KB19999999", Source: src, SHA256: tc.sha}, nil, 3*time.Minute)
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "nothing was installed") {
			t.Errorf("%s: %v", tc.name, err)
		}
		if got := staged(); got != "0" {
			t.Errorf("%s: %s entries left in the staging folder", tc.name, got)
		}
	}
	// Windows Server 2025's cumulative .msu files are WIM files, refused
	// by their magic before anything is expanded.
	wim := append([]byte("MSWIM\x00\x00\x00"), make([]byte, 200)...)
	wimPath := dir + `\wim.msu`
	putFile(t, c, wimPath, wim)
	wh := sha256.Sum256(wim)
	if _, _, err := windows.ApplyHotfix(ctx, c, windows.Hotfix{KB: "KB5043080", Source: wimPath, SHA256: hex.EncodeToString(wh[:])}, nil, 3*time.Minute); err == nil || !strings.Contains(err.Error(), "WIM-format .msu files (Windows Server 2025 cumulative and checkpoint updates) aren't supported yet; nothing was installed") {
		t.Errorf("a WIM .msu: %v", err)
	}
	if got := staged(); got != "0" {
		t.Errorf("a WIM .msu: %s entries left in the staging folder", got)
	}
	// Cabinets built here, with only the header and file list Conn3x reads
	// before expand.exe runs, which never gets to.
	for i, tc := range []struct {
		name  string
		flags uint16
		files []string
		want  string
	}{
		{"one of a set", 1, []string{"a.cab"}, "one of a set of cabinets"},
		{"the last of a set", 2, []string{"a.cab"}, "one of a set of cabinets"},
		{"a device name", 0, []string{"a.cab", "CON.txt"}, "isn't a plain file name"},
		{"a device name, no extension", 0, []string{"com1"}, "isn't a plain file name"},
		{"a path", 0, []string{`..\evil.cab`}, "isn't a plain file name"},
		{"a stream", 0, []string{"a.cab:x"}, "isn't a plain file name"},
	} {
		b := cabinet(tc.flags, tc.files...)
		path := fmt.Sprintf(`%s\crafted%d.msu`, dir, i)
		putFile(t, c, path, b)
		h := sha256.Sum256(b)
		_, _, err := windows.ApplyHotfix(ctx, c, windows.Hotfix{KB: "KB19999999", Source: path, SHA256: hex.EncodeToString(h[:])}, nil, 3*time.Minute)
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "nothing was installed") {
			t.Errorf("%s: %v", tc.name, err)
		}
		if got := staged(); got != "0" {
			t.Errorf("%s: %s entries left in the staging folder", tc.name, got)
		}
	}
}

// cabinet builds a cabinet's CFHEADER and CFFILE entries, with no data: all
// Conn3x reads of an .msu before it's expanded.
func cabinet(flags uint16, files ...string) []byte {
	b := make([]byte, 36)
	copy(b, "MSCF")
	binary.LittleEndian.PutUint32(b[16:], 36) // coffFiles
	b[24], b[25] = 3, 1                       // version 1.3
	binary.LittleEndian.PutUint16(b[28:], uint16(len(files)))
	binary.LittleEndian.PutUint16(b[30:], flags)
	for _, f := range files {
		b = append(b, make([]byte, 16)...)
		b = append(b, f...)
		b = append(b, 0)
	}
	binary.LittleEndian.PutUint32(b[8:], uint32(len(b))) // cbCabinet
	return b
}

// TestHotfixInstallOnEC2 installs a real .msu on a host that's behind, and
// reboots it, which no CI runner can do. Run it by hand against a Windows
// Server 2022 instance on AWS EC2, as the other reboot tests are:
//
//	CONN3X_WIN_BIN, CONN3X_WIN_HOST, CONN3X_WIN_USER, CONN3X_WIN_KEY,
//	CONN3X_WIN_HOST_KEY and CONN3X_WIN_REBOOT, as for TestPackageRebootFlow;
//	CONN3X_HOTFIX_KB, CONN3X_HOTFIX_URL and CONN3X_HOTFIX_SHA256 for an .msu
//	from the Microsoft Update Catalog the host doesn't have yet;
//	CONN3X_HOTFIX_REMOVE=1 to remove it again after.
func TestHotfixInstallOnEC2(t *testing.T) {
	bin := os.Getenv("CONN3X_WIN_BIN")
	kb, url, sum := os.Getenv("CONN3X_HOTFIX_KB"), os.Getenv("CONN3X_HOTFIX_URL"), os.Getenv("CONN3X_HOTFIX_SHA256")
	if bin == "" || os.Getenv("CONN3X_WIN_REBOOT") == "" || kb == "" || url == "" || sum == "" {
		t.Skip("needs CONN3X_WIN_BIN, CONN3X_WIN_REBOOT and CONN3X_HOTFIX_KB, _URL and _SHA256")
	}
	c := connect(t)
	if s, err := windows.ReadHotfix(context.Background(), c, kb, nil); err != nil || s.Installed {
		t.Fatalf("%s before the test: %+v, %v", kb, s, err)
	}
	dir := t.TempDir()
	key := env(t, "CONN3X_WIN_KEY")
	if abs, err := filepath.Abs(key); err == nil {
		key = abs
	}
	write := func(steps string) {
		t.Helper()
		src := fmt.Sprintf(`
circuit "win" {
  hosts = { vm = %q }
  ssh {
    user             = %q
    private_key_file = %q
    host_key         = %q
    become           = true
  }
  %s
}
`, env(t, "CONN3X_WIN_HOST"), env(t, "CONN3X_WIN_USER"), key, env(t, "CONN3X_WIN_HOST_KEY"), steps)
		if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// No time limit of its own: a cumulative update can take most of an hour.
	tool := func(want int, args ...string) string {
		t.Helper()
		t.Logf("%s: conn3x %s", time.Now().UTC().Format("15:04:05"), args[0])
		cmd := exec.Command(bin, append(args, "-no-color", "-input=false")...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if code != want {
			t.Fatalf("%s: exit %d, want %d\n%s", args[0], code, want, out)
		}
		return string(out)
	}
	hotfix := fmt.Sprintf(`step "hotfix" {
    windows_hotfix {
      kb      = %q
      url     = %q
      sha256  = %q
      timeout = "60m"
    }
  }`, kb, url, sum)
	reboot := `
  step "reboot_if_needed" {
    windows_reboot {
      only_if_pending = true
    }
  }`

	// The install alone: it reports and records the reboot it needs.
	write(hotfix)
	tool(0, "init")
	tool(2, "plan", "-detailed-exitcode")
	tool(0, "apply", "-auto-approve")
	// Read as the step reads it: by the KB, or by the packages its .msu
	// carried, which is how a cumulative update is found before a reboot.
	if s, err := windows.ReadHotfix(context.Background(), c, kb, nil); err != nil {
		t.Fatal(err)
	} else {
		t.Logf("%s by its KB alone: %+v", kb, s)
	}
	if out := tool(0, "plan", "-detailed-exitcode"); !strings.Contains(out, "No changes.") {
		t.Errorf("plan after the install, before the reboot:\n%s", out)
	}
	pending, _ := windows.PendingReboot(context.Background(), c)
	t.Logf("pending reboot after the install: %v", pending)

	// The reboot step takes it, and then nothing is left to do.
	write(hotfix + reboot)
	boot, _ := windows.BootID(context.Background(), c)
	tool(0, "apply", "-auto-approve")
	c = connect(t)
	if after, _ := windows.BootID(context.Background(), c); pending && after == boot {
		t.Error("a reboot was pending, and none happened")
	}
	if out := tool(0, "plan", "-detailed-exitcode"); !strings.Contains(out, "No changes.") {
		t.Errorf("plan after the reboot:\n%s", out)
	}

	if os.Getenv("CONN3X_HOTFIX_REMOVE") == "" {
		return
	}
	write(strings.Replace(hotfix, `url     = `+fmt.Sprintf("%q", url)+"\n      sha256  = "+fmt.Sprintf("%q", sum), `state   = "absent"`, 1) + reboot)
	tool(0, "apply", "-auto-approve")
	c = connect(t)
	if s, err := windows.ReadHotfix(context.Background(), c, kb, nil); err != nil || s.Installed {
		t.Errorf("%s after the removal: %+v, %v", kb, s, err)
	}
	if out := tool(0, "plan", "-detailed-exitcode"); !strings.Contains(out, "No changes.") {
		t.Errorf("plan after the removal:\n%s", out)
	}
}

// cabSpec is one cabinet to build on the host with makecab.exe: text files
// by name, and cabinets built before it, by name.
type cabSpec struct {
	name    string
	files   map[string]string
	include []string
}

// makeCabs builds the cabinets in dir, in order, and returns the last one's
// SHA-256.
func makeCabs(t *testing.T, c *ssh.Client, dir string, cabs ...cabSpec) string {
	t.Helper()
	var specs []map[string]any
	for _, cb := range cabs {
		specs = append(specs, map[string]any{"name": cb.name, "files": cb.files, "include": append([]string{}, cb.include...)})
	}
	res := run(t, c, `param($A)
$d = $A.d
$n = 0
foreach ($cab in $A.cabs) {
  $n++
  $src = Join-Path $d ('src' + $n)
  [void][IO.Directory]::CreateDirectory($src)
  # Each + in its own parentheses: in an array, a comma binds tighter.
  $lines = @(('.Set CabinetNameTemplate=' + $cab['name']), ".Set DiskDirectoryTemplate=$d", '.Set Cabinet=on', '.Set Compress=on', '.Set MaxDiskSize=0')
  foreach ($k in $cab['files'].Keys) {
    [IO.File]::WriteAllText((Join-Path $src $k), [string]$cab['files'][$k])
    $lines += '"' + (Join-Path $src $k) + '"'
  }
  foreach ($k in $cab['include']) { $lines += '"' + (Join-Path $d $k) + '"' }
  [IO.File]::WriteAllLines((Join-Path $src 'cab.ddf'), $lines)
  Push-Location $src
  try { & "$env:WINDIR\System32\makecab.exe" /F (Join-Path $src 'cab.ddf') | Out-Null; if ($LASTEXITCODE) { throw "makecab exited with $LASTEXITCODE" } } finally { Pop-Location }
}
(Get-FileHash -LiteralPath (Join-Path $d $A.cabs[-1]['name']) -Algorithm SHA256).Hash.ToLowerInvariant()`, map[string]any{"d": dir, "cabs": specs})
	return strings.TrimSpace(res.Text)
}

// mum is an update.mum with this identity, as a cabinet's own manifest. A
// servicing stack's says permanence="permanent".
func mum(name, version string) string {
	permanence := ""
	if strings.Contains(name, "ServicingStack") {
		permanence = ` permanence="permanent"`
	}
	return `<?xml version="1.0" encoding="utf-8"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v3" manifestVersion="1.0">
  <assemblyIdentity name="` + name + `" version="` + version + `" processorArchitecture="amd64" language="neutral" publicKeyToken="31bf3856ad364e35"/>
  <package identifier="KB" releaseType="Update"` + permanence + `><update name="x"><package integrate="hidden"><assemblyIdentity name="Inner" version="1.0.0.0" processorArchitecture="amd64" language="neutral" publicKeyToken="31bf3856ad364e35"/></package></update></package>
</assembly>
`
}

// manifest is a second file for every stand-in update .cab, as real ones
// hold many: expand.exe writes a one-file cabinet's file under the
// cabinet's own name, which the step refuses.
const manifest = "<assembly/>"

// Two .xml shapes from real catalog .msu files for Windows Server 2022: a
// fix whose package the .xml names properly (KB5012170, with a source that
// says .CAB where the file is .cab), and a cumulative update whose own
// package it names only by a placeholder, Multiple_Packages 0.0.0.0
// (KB5071547), beside a servicing stack it names properly. Both have the
// unattend default namespace.
const (
	kb5012170XML = `<?xml version="1.0" encoding="UTF-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend"><servicing><package action="install">
<assemblyIdentity name="Package_for_KB5012170" version="20348.880.1.1" language="neutral" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35"/>
<source location="%configsetroot%\Windows10.0-KB5012170-x64_PSFX.CAB" />
</package></servicing></unattend>
`
	kb5071547XML = `<?xml version="1.0" encoding="UTF-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend"><servicing>
<package action="install">
<assemblyIdentity name="Package_for_ServicingStack_4529" version="20348.4529.1.1" language="neutral" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" />
<source location="%configsetroot%\SSU-20348.4529-x64.cab" />
</package>
<package action="install">
<assemblyIdentity name="Multiple_Packages" version="0.0.0.0" language="neutral" processorArchitecture="" publicKeyToken="" />
<source location="%configsetroot%\Windows10.0-KB5071547-x64.cab" />
</package>
</servicing></unattend>
`
)

func props(kb string) string {
	return "Installation Type=\"Server\"\r\nKB Article Number=\"" + strings.TrimPrefix(kb, "KB") + "\"\r\n"
}

// TestHotfixRealLayout packs those .xml shapes, with stand-in .cab files
// that hold an update.mum each, into .msu files with makecab.exe, and checks
// Conn3x reads them all the way to DISM: the KB, the .CAB in any case, and
// each identity from its update.mum, not the placeholder. DISM then refuses
// the stand-ins, so nothing installs.
func TestHotfixRealLayout(t *testing.T) {
	c := connect(t)
	ctx := context.Background()
	for _, tc := range []struct {
		kb    string
		cabs  []cabSpec
		after string // what DISM's refusal, or the check after it, may name
	}{
		{"KB5012170", []cabSpec{
			{name: "WSUSSCAN.cab", files: map[string]string{"wsusscan.xml": "<x/>"}},
			{name: "Windows10.0-KB5012170-x64_PSFX.cab", files: map[string]string{"update.mum": mum("Package_for_KB5012170", "20348.880.1.1"), "a.manifest": manifest}},
			{name: "kb5012170.msu", files: map[string]string{"Windows10.0-KB5012170-x64_PSFX.xml": kb5012170XML, "Windows10.0-KB5012170-x64-pkgProperties_PSFX.txt": props("KB5012170")},
				include: []string{"WSUSSCAN.cab", "Windows10.0-KB5012170-x64_PSFX.cab"}},
		}, "Package_for_KB5012170~31bf3856ad364e35~amd64~~20348.880.1.1"},
		{"KB5071547", []cabSpec{
			{name: "WSUSSCAN.cab", files: map[string]string{"wsusscan.xml": "<x/>"}},
			{name: "SSU-20348.4529-x64.cab", files: map[string]string{"update.mum": mum("Package_for_ServicingStack_4529", "20348.4529.1.1"), "a.manifest": manifest}},
			{name: "Windows10.0-KB5071547-x64.cab", files: map[string]string{"update.mum": mum("Package_for_RollupFix", "20348.4529.1.9"), "a.manifest": manifest}},
			{name: "kb5071547.msu", files: map[string]string{"Windows10.0-KB5071547-x64.xml": kb5071547XML, "Windows10.0-KB5071547-x64-pkgProperties.txt": props("KB5071547")},
				include: []string{"WSUSSCAN.cab", "SSU-20348.4529-x64.cab", "Windows10.0-KB5071547-x64.cab"}},
		}, "Package_for_"},
	} {
		dir := tempDir(t, c)
		sum := makeCabs(t, c, dir, tc.cabs...)
		msu := dir + `\` + tc.cabs[len(tc.cabs)-1].name
		_, _, err := windows.ApplyHotfix(ctx, c, windows.Hotfix{KB: tc.kb, Source: msu, SHA256: sum}, nil, 10*time.Minute)
		t.Logf("%s: %v", tc.kb, err)
		// Past every check of Conn3x's own: the only refusal left is DISM's,
		// or the check after it, which names an identity from an update.mum.
		dismSaid := err != nil && (strings.Contains(err.Error(), "dism.exe exited with") || strings.Contains(err.Error(), "doesn't apply to this host") || strings.Contains(err.Error(), "DISM finished, but its package "+tc.after))
		if !dismSaid || strings.Contains(err.Error(), "Multiple_Packages") {
			t.Errorf("%s: err = %v, want DISM's own refusal", tc.kb, err)
		}
		// Another KB is refused by the same properties file, before DISM.
		if _, _, err := windows.ApplyHotfix(ctx, c, windows.Hotfix{KB: "KB1999999", Source: msu, SHA256: sum}, nil, 3*time.Minute); err == nil || !strings.Contains(err.Error(), "the .msu is "+tc.kb+", not KB1999999") {
			t.Errorf("%s as another KB: %v", tc.kb, err)
		}
	}
	// An update .cab whose names climb out, or with another update.mum in a
	// folder of it, is refused before expand.exe takes update.mum out of it.
	// The inner cabinet is built here, header and file list only, which is
	// all Conn3x reads of it before then.
	for i, tc := range []struct {
		names []string
		want  string
	}{
		{[]string{"update.mum", `..\x\update.mum`}, "climbs out of where it's expanded"},
		{[]string{"update.mum", `C:\x\update.mum`}, "climbs out of where it's expanded"},
		{[]string{"update.mum", `/x/update.mum`}, "climbs out of where it's expanded"},
		{[]string{"update.mum", `sub\update.mum`}, "doesn't hold one update.mum, at the top"},
		{[]string{`sub\update.mum`}, "doesn't hold one update.mum, at the top"},
		{[]string{"update.mum", `a\..\b`}, "climbs out of where it's expanded"},
		{[]string{"update.mum", `/..`}, "climbs out of where it's expanded"},
		{[]string{"update.mum", `a\.\b`}, "climbs out of where it's expanded"},
		{[]string{"update.mum", `a\\b`}, "climbs out of where it's expanded"},
		{[]string{"amd64_x\\a.manifest", "update.mum"}, ""},
		// Real names, from KB5137284 and KB5071547's servicing stack: Windows
		// shortens a long part with two dots in the middle.
		{[]string{"x86_netfx4-workflowserv..ormancecounters_dll_b03f5f7f11d50a3a_4.0.15920.100_none_f655db3893d2eaba.manifest", "update.mum"}, ""},
		{[]string{"amd64_deployment-4bc5e747..ee930496d8b4658bcdb_31bf3856ad364e35_10.0.20348.4400_none_23decec06c95592c.manifest", "update.mum"}, ""},
	} {
		dir := tempDir(t, c)
		putFile(t, c, dir+`\Windows10.0-KB5012170-x64_PSFX.cab`, cabinet(0, tc.names...))
		sum := makeCabs(t, c, dir, cabSpec{name: "kb.msu", files: map[string]string{"Windows10.0-KB5012170-x64_PSFX.xml": kb5012170XML, "p.txt": props("KB5012170")}, include: []string{"Windows10.0-KB5012170-x64_PSFX.cab"}})
		_, _, err := windows.ApplyHotfix(ctx, c, windows.Hotfix{KB: "KB5012170", Source: dir + `\kb.msu`, SHA256: sum}, nil, 5*time.Minute)
		if tc.want == "" {
			// Plain folders inside the .cab are fine: it gets as far as
			// expand.exe, which finds no data in this stand-in.
			if err == nil || strings.Contains(err.Error(), "climbs out") || strings.Contains(err.Error(), "update.mum, at the top") {
				t.Errorf("%d %q: %v", i, tc.names, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "nothing was installed") {
			t.Errorf("%d %q: %v", i, tc.names, err)
		}
		left := strings.TrimSpace(run(t, c, `$d = Join-Path $env:ProgramData 'Conn3x'
"$(@(Get-ChildItem -LiteralPath (Join-Path $d 'packages') -Force).Count) $([IO.Directory]::Exists((Join-Path $d 'x'))) $([IO.Directory]::Exists((Join-Path $d 'packages\x'))) $([IO.Directory]::Exists('C:\x'))"`, nil).Text)
		if left != "0 False False False" {
			t.Errorf("%d %q: left behind %s", i, tc.names, left)
		}
	}
	// An update .cab without its update.mum is refused before DISM.
	dir := tempDir(t, c)
	sum := makeCabs(t, c, dir,
		cabSpec{name: "Windows10.0-KB5012170-x64_PSFX.cab", files: map[string]string{"other.mum": mum("Package_for_KB5012170", "20348.880.1.1"), "a.manifest": manifest}},
		cabSpec{name: "kb.msu", files: map[string]string{"Windows10.0-KB5012170-x64_PSFX.xml": kb5012170XML, "p.txt": props("KB5012170")}, include: []string{"Windows10.0-KB5012170-x64_PSFX.cab"}})
	if _, _, err := windows.ApplyHotfix(ctx, c, windows.Hotfix{KB: "KB5012170", Source: dir + `\kb.msu`, SHA256: sum}, nil, 3*time.Minute); err == nil || !strings.Contains(err.Error(), "doesn't hold one update.mum, at the top") {
		t.Errorf("no update.mum: %v", err)
	}
}
