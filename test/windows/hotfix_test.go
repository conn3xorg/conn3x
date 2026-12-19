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

// The .xml and properties file of a real catalog .msu, KB5012170 for
// Windows Server 2022, exactly as they are: a default namespace, and a
// source that says .CAB where the file is .cab.
const (
	kb5012170XML = `<?xml version="1.0" encoding="UTF-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend"><servicing><package action="install">
<assemblyIdentity name="Package_for_KB5012170" version="20348.880.1.1" language="neutral" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35"/>
<source location="%configsetroot%\Windows10.0-KB5012170-x64_PSFX.CAB" />
</package></servicing></unattend>
`
	kb5012170TXT = "Installation Type=\"Server\"\r\nKB Article Number=\"5012170\"\r\n"
)

// TestHotfixRealLayout packs those two files, with stand-ins for the two
// .cab files, into an .msu with makecab.exe, and checks Conn3x reads it all
// the way to DISM: the KB, the .CAB in any case, the package's identity.
// DISM then refuses the stand-in update, so nothing installs.
func TestHotfixRealLayout(t *testing.T) {
	c := connect(t)
	dir := tempDir(t, c)
	res := run(t, c, `param($A)
$d = $A.d
[IO.File]::WriteAllText("$d\Windows10.0-KB5012170-x64_PSFX.xml", $A.xml)
[IO.File]::WriteAllText("$d\Windows10.0-KB5012170-x64-pkgProperties_PSFX.txt", $A.txt)
[IO.File]::WriteAllText("$d\stand-in.txt", 'not an update')
foreach ($cab in 'WSUSSCAN.cab', 'Windows10.0-KB5012170-x64_PSFX.cab') {
  & "$env:WINDIR\System32\makecab.exe" "$d\stand-in.txt" "$d\$cab" | Out-Null
  if ($LASTEXITCODE) { throw "makecab $cab exited with $LASTEXITCODE" }
}
$ddf = @('.Set CabinetNameTemplate=kb5012170.msu', ".Set DiskDirectoryTemplate=$d", '.Set Cabinet=on', '.Set Compress=on', '.Set MaxDiskSize=0',
  """$d\WSUSSCAN.cab""", """$d\Windows10.0-KB5012170-x64_PSFX.cab""", """$d\Windows10.0-KB5012170-x64_PSFX.xml""", """$d\Windows10.0-KB5012170-x64-pkgProperties_PSFX.txt""")
[IO.File]::WriteAllLines("$d\msu.ddf", $ddf)
Push-Location $d
try { & "$env:WINDIR\System32\makecab.exe" /F "$d\msu.ddf" | Out-Null; if ($LASTEXITCODE) { throw "makecab exited with $LASTEXITCODE" } } finally { Pop-Location }
(Get-FileHash -LiteralPath "$d\kb5012170.msu" -Algorithm SHA256).Hash.ToLowerInvariant()`, map[string]any{"d": dir, "xml": kb5012170XML, "txt": kb5012170TXT})
	sum := strings.TrimSpace(res.Text)
	_, _, err := windows.ApplyHotfix(context.Background(), c, windows.Hotfix{KB: "KB5012170", Source: dir + `\kb5012170.msu`, SHA256: sum}, nil, 10*time.Minute)
	t.Logf("result: %v", err)
	// Past every check of Conn3x's own: the only refusal left is DISM's, or
	// the check after it, which names the identity read from the .xml.
	dismSaid := err != nil && (strings.Contains(err.Error(), "dism.exe exited with") || strings.Contains(err.Error(), "doesn't apply to this host") || strings.Contains(err.Error(), "DISM finished, but its package Package_for_KB5012170~31bf3856ad364e35~amd64~~20348.880.1.1 is"))
	if !dismSaid {
		t.Errorf("err = %v, want DISM's own refusal", err)
	}
	// The wrong KB is refused before DISM, from the same properties file.
	if _, _, err := windows.ApplyHotfix(context.Background(), c, windows.Hotfix{KB: "KB5012171", Source: dir + `\kb5012170.msu`, SHA256: sum}, nil, 3*time.Minute); err == nil || !strings.Contains(err.Error(), "the .msu is KB5012170, not KB5012171") {
		t.Errorf("another KB: %v", err)
	}
}
