// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build windowshost

package windowshost

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
	"github.com/opentofu/opentofu/internal/conn3x/modules/windows/ps"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// 7-Zip 24.09's MSI, for the download path.
const (
	sevenZipURL  = "https://github.com/ip7z/7zip/releases/download/24.09/7z2409-x64.msi"
	sevenZipSum  = "ec6af1ea0367d16dde6639a89a080a524cebc4d4bedfe00ed0cac4b865a918d8"
	sevenZipCode = "{23170F69-40C1-2702-2409-000001000000}"
)

func newGUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return strings.ToUpper(fmt.Sprintf("{%x-%x-%x-%x-%x}", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]))
}

// testMSI is a package built on the host, with no files: it writes the ECHO
// property to HKLM\SOFTWARE\Conn3xTestPkg\<code>, and with reboot, asks for a
// restart, so msiexec exits 3010.
type testMSI struct {
	Path, SHA256, Code string
}

func buildMSI(t *testing.T, c *ssh.Client, dir string, reboot bool) testMSI {
	t.Helper()
	code := newGUID()
	key := `SOFTWARE\Conn3xTestPkg\` + code
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	sql := []string{
		"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)",
		"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)",
		"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
		"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
		"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
		"CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Value` LONGCHAR LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)",
		"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)",
		"CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)",
		"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
		"INSERT INTO `Directory` (`Directory`, `DefaultDir`) VALUES ('TARGETDIR', 'SourceDir')",
		"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('Main', " + q(newGUID()) + ", 'TARGETDIR', 260, 'Reg')",
		"INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('Reg', 2, " + q(key) + ", 'echo', '[ECHO]', 'Main')",
		"INSERT INTO `Feature` (`Feature`, `Title`, `Display`, `Level`, `Attributes`) VALUES ('Main', 'Main', 1, 1, 0)",
		"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('Main', 'Main')",
		"INSERT INTO `Media` (`DiskId`, `LastSequence`) VALUES (1, 0)",
	}
	for k, v := range map[string]string{
		"ProductCode": code, "ProductName": "Conn3x test package", "ProductVersion": "1.0.0", "Manufacturer": "Conn3x",
		"ProductLanguage": "1033", "UpgradeCode": newGUID(), "ALLUSERS": "1", "ECHO": "none",
	} {
		sql = append(sql, "INSERT INTO `Property` (`Property`, `Value`) VALUES ("+q(k)+", "+q(v)+")")
	}
	seq := map[string]int{
		"CostInitialize": 800, "FileCost": 900, "CostFinalize": 1000, "InstallValidate": 1400, "InstallInitialize": 1500,
		"ProcessComponents": 1600, "UnpublishFeatures": 1800, "RemoveRegistryValues": 2600, "WriteRegistryValues": 5000,
		"RegisterUser": 6000, "RegisterProduct": 6100, "PublishFeatures": 6300, "PublishProduct": 6400, "InstallFinalize": 6600,
	}
	for a, n := range seq {
		sql = append(sql, fmt.Sprintf("INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('%s', %d)", a, n))
	}
	if reboot {
		sql = append(sql, "INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('ScheduleReboot', 'NOT REMOVE', 6590)")
	}
	path := dir + `\` + strings.Trim(code, "{}") + ".msi"
	res := run(t, c, `param($A)
function Invoke-Com($o, [string]$name, [string]$kind, $list) { $o.GetType().InvokeMember($name, $kind, $null, $o, $list) }
$i = New-Object -ComObject WindowsInstaller.Installer
$db = Invoke-Com $i 'OpenDatabase' 'InvokeMethod' @($A.path, 3)
foreach ($s in $A.sql) {
  $v = Invoke-Com $db 'OpenView' 'InvokeMethod' @($s)
  [void](Invoke-Com $v 'Execute' 'InvokeMethod' $null)
  [void](Invoke-Com $v 'Close' 'InvokeMethod' $null)
  [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($v)
}
$si = Invoke-Com $db 'SummaryInformation' 'GetProperty' @(20)
foreach ($p in @(@(2, 'Installation Database'), @(3, 'Conn3x test package'), @(7, 'x64;1033'), @(9, $A.package), @(14, 200), @(15, 2))) {
  [void](Invoke-Com $si 'Property' 'SetProperty' @($p[0], $p[1]))
}
[void](Invoke-Com $si 'Persist' 'InvokeMethod' $null)
[void](Invoke-Com $db 'Commit' 'InvokeMethod' $null)
[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($si)
[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db)
[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($i)
$si = $db = $i = $v = $null
[GC]::Collect(); [GC]::WaitForPendingFinalizers()
(Get-FileHash -LiteralPath $A.path -Algorithm SHA256).Hash.ToLowerInvariant()`, map[string]any{"path": path, "sql": sql, "package": newGUID()})
	m := testMSI{Path: path, SHA256: strings.TrimSpace(res.Text), Code: code}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		_, _ = windows.ApplyPackage(ctx, c, windows.Package{ProductCode: code, Absent: true}, 5*time.Minute)
		_, _ = ps.User(ctx, c, `param($A) [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree($A.k, $false)`, map[string]any{"k": key}, time.Minute)
	})
	return m
}

// echoed is what the test package wrote for its ECHO property.
func echoed(t *testing.T, c *ssh.Client, code string) string {
	t.Helper()
	return run(t, c, `param($A) $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Conn3xTestPkg\' + $A.c); if ($k) { [string]$k.GetValue('echo') }`, map[string]any{"c": code}).Text
}

// clearRebootMarker undoes what a 3010 left, so other tests start clean.
func clearRebootMarker(t *testing.T, c *ssh.Client) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = ps.User(ctx, c, `[Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey('SOFTWARE\Conn3x\RebootRequired', $false)`, nil, time.Minute)
	})
}

func TestPackageFromSource(t *testing.T) {
	c := connect(t)
	ctx := context.Background()
	dir := tempDir(t, c)
	m := buildMSI(t, c, dir, false)
	if ok, err := windows.PackageInstalled(ctx, c, m.Code); err != nil || ok {
		t.Fatalf("before: %v, %v", ok, err)
	}
	// A property value with everything msiexec, cmd.exe or PowerShell might
	// read as syntax arrives as one literal value.
	value := `say "hi" $(New-Item C:\marker) %PATH% ; & | B="x" C:\dir\`
	p := windows.Package{ProductCode: strings.ToLower(m.Code), Source: m.Path, SHA256: strings.ToUpper(m.SHA256), Properties: map[string]string{"ECHO": value}}
	restart, err := windows.ApplyPackage(ctx, c, p, 10*time.Minute)
	if err != nil || restart {
		t.Fatalf("install: restart %v, %v", restart, err)
	}
	if ok, _ := windows.PackageInstalled(ctx, c, m.Code); !ok {
		t.Fatal("not listed as installed")
	}
	if got := strings.TrimRight(echoed(t, c, m.Code), "\r\n"); got != value {
		t.Errorf("property arrived as %q", got)
	}
	// Staged copies don't stay, and only SYSTEM and Administrators have rights
	// on the folder.
	res := run(t, c, `$d = Join-Path $env:ProgramData 'Conn3x\packages'
$acl = Get-Acl -LiteralPath $d
"files=$(@(Get-ChildItem -LiteralPath $d -Force).Count) sids=$((@($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)) -join ',')"`, nil)
	if got := strings.TrimSpace(res.Text); got != "files=0 sids=S-1-5-18,S-1-5-32-544" {
		t.Errorf("staging folder: %s", got)
	}
	if _, err := windows.ApplyPackage(ctx, c, windows.Package{ProductCode: m.Code, Absent: true}, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if ok, _ := windows.PackageInstalled(ctx, c, m.Code); ok {
		t.Error("still installed after removal")
	}
	if got := strings.TrimSpace(run(t, c, `Test-Path -LiteralPath 'C:\marker'`, nil).Text); got != "False" {
		t.Error("a property value ran")
	}
}

// A file that doesn't match its SHA-256 never reaches msiexec, and goes.
func TestPackageWrongHash(t *testing.T) {
	c := connect(t)
	ctx := context.Background()
	m := buildMSI(t, c, tempDir(t, c), false)
	// What a run that died would leave in the staging folder goes too.
	run(t, c, `$d = Join-Path $env:ProgramData 'Conn3x\packages'; [void][IO.Directory]::CreateDirectory($d); [IO.File]::WriteAllText((Join-Path $d 'stray.msi'), 'x')`, nil)
	wrong := strings.Repeat("0", 64)
	_, err := windows.ApplyPackage(ctx, c, windows.Package{ProductCode: m.Code, Source: m.Path, SHA256: wrong}, 10*time.Minute)
	if err == nil || !strings.Contains(err.Error(), "nothing was installed") {
		t.Fatalf("err = %v", err)
	}
	if ok, _ := windows.PackageInstalled(ctx, c, m.Code); ok {
		t.Error("installed anyway")
	}
	if got := strings.TrimSpace(run(t, c, `@(Get-ChildItem -LiteralPath (Join-Path $env:ProgramData 'Conn3x\packages') -Force).Count`, nil).Text); got != "0" {
		t.Errorf("%s files left in the staging folder", got)
	}
}

// Leftovers in staging are cleared through handles, without following a
// link: a junction, a symlink or a hard link there goes, and what it points to
// stays. A read-only file goes too, and so does a tree five levels deep.
func TestWritesDontFollowLinksInStagingCleanup(t *testing.T) {
	c := connect(t)
	ctx := context.Background()
	dir := tempDir(t, c)
	m := buildMSI(t, c, dir, false)
	target, targetDir := mklinks(t, c, dir)
	id := strings.Trim(newGUID(), "{}")
	args := map[string]any{"target": target, "targetDir": targetDir, "id": id}
	t.Cleanup(func() {
		// rmdir /s removes a junction, not what's in its target.
		_, _ = ps.User(context.Background(), c, `param($A)
$p = Join-Path $env:ProgramData 'Conn3x\packages'
foreach ($n in 'kept', 'cleared', 'swapped') { $d = Join-Path $p "$n-$($A.id)"; if (Test-Path -LiteralPath $d) { & cmd.exe /c rmdir /s /q "$d" } }
$global:LASTEXITCODE = 0`, args, time.Minute)
	})
	run(t, c, `param($A)
$p = Join-Path $env:ProgramData 'Conn3x\packages'
$d = Join-Path $p "kept-$($A.id)"
[void][IO.Directory]::CreateDirectory("$d\sub\deeper\deepest")
[IO.File]::WriteAllText("$d\stray.exe", 'x')
[IO.File]::SetAttributes("$d\stray.exe", 'ReadOnly')
[IO.File]::WriteAllText("$d\sub\keep.txt", 'x')
[IO.File]::WriteAllText("$d\sub\deeper\keep.txt", 'x')
[IO.File]::WriteAllText("$d\sub\deeper\deepest\keep.txt", 'x')
& cmd.exe /c mklink "$d\sym.txt" "$($A.target)" | Out-Null
if ($LASTEXITCODE) { throw 'mklink' }
& cmd.exe /c mklink /H "$d\hard.txt" "$($A.target)" | Out-Null
if ($LASTEXITCODE) { throw 'mklink /H' }
& cmd.exe /c mklink /J "$d\sub\junction" "$($A.targetDir)" | Out-Null
if ($LASTEXITCODE) { throw 'mklink /J' }
$e = Join-Path $p "cleared-$($A.id)"
[void][IO.Directory]::CreateDirectory("$e\sub")
[IO.File]::WriteAllText("$e\sub\update.mum", 'x')
& cmd.exe /c mklink /J (Join-Path $p "swapped-$($A.id)") "$($A.targetDir)" | Out-Null
if ($LASTEXITCODE) { throw 'mklink /J' }
$global:LASTEXITCODE = 0`, args)
	// The leftovers are cleared before the hash is checked.
	_, err := windows.ApplyPackage(ctx, c, windows.Package{ProductCode: m.Code, Source: m.Path, SHA256: strings.Repeat("0", 64)}, 10*time.Minute)
	if err == nil || !strings.Contains(err.Error(), "nothing was installed") {
		t.Fatalf("err = %v", err)
	}
	res := run(t, c, `param($A)
$p = Join-Path $env:ProgramData 'Conn3x\packages'
$d = Join-Path $p "kept-$($A.id)"
"kept=$(Test-Path -LiteralPath $d) cleared=$(Test-Path -LiteralPath (Join-Path $p "cleared-$($A.id)")) swapped=$(Test-Path -LiteralPath (Join-Path $p "swapped-$($A.id)")) target=$([IO.File]::ReadAllText($A.target)) inside=$([IO.File]::Exists($A.targetDir + '\inside.txt'))"`, args)
	want := "kept=False cleared=False swapped=False target=original inside=True"
	if got := strings.TrimSpace(res.Text); got != want {
		t.Errorf("after cleanup:\n got %s\nwant %s", got, want)
	}
}

// A staging folder someone else could change is refused, not used.
func TestPackageRefusesOpenStagingFolder(t *testing.T) {
	c := connect(t)
	ctx := context.Background()
	m := buildMSI(t, c, tempDir(t, c), false)
	reset := `$d = Join-Path $env:ProgramData 'Conn3x\packages'; if ([IO.Directory]::Exists($d)) { [IO.Directory]::Delete($d, $true) }`
	t.Cleanup(func() { _, _ = ps.User(context.Background(), c, reset, nil, time.Minute) })
	run(t, c, reset+`
[void][IO.Directory]::CreateDirectory($d)
$acl = Get-Acl -LiteralPath $d
$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(([Security.Principal.SecurityIdentifier]'S-1-5-32-545'), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
Set-Acl -LiteralPath $d -AclObject $acl`, nil)
	_, err := windows.ApplyPackage(ctx, c, windows.Package{ProductCode: m.Code, Source: m.Path, SHA256: m.SHA256}, 10*time.Minute)
	if err == nil || !strings.Contains(err.Error(), "can rename or replace") {
		t.Fatalf("err = %v", err)
	}
	if ok, _ := windows.PackageInstalled(ctx, c, m.Code); ok {
		t.Error("installed from an open folder")
	}
}

// A staging folder made by hand has ProgramData's rules, which let any user
// add files to it. It's used, and left for administrators only.
func TestPackageLocksStagingFolderMadeByHand(t *testing.T) {
	c := connect(t)
	ctx := context.Background()
	m := buildMSI(t, c, tempDir(t, c), false)
	reset := `$d = Join-Path $env:ProgramData 'Conn3x'; if ([IO.Directory]::Exists($d)) { [IO.Directory]::Delete($d, $true) }`
	t.Cleanup(func() {
		_, _ = windows.ApplyPackage(context.Background(), c, windows.Package{ProductCode: m.Code, Absent: true}, 10*time.Minute)
		_, _ = ps.User(context.Background(), c, reset, nil, time.Minute)
	})
	before := strings.TrimSpace(run(t, c, reset+`
[void][IO.Directory]::CreateDirectory((Join-Path $d 'packages'))
(Get-Acl -LiteralPath (Join-Path $d 'packages')).Sddl`, nil).Text)
	if !strings.Contains(before, ";BU)") {
		t.Skipf("ProgramData gives Users nothing to inherit here: %s", before)
	}
	if _, err := windows.ApplyPackage(ctx, c, windows.Package{ProductCode: m.Code, Source: m.Path, SHA256: m.SHA256}, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{`Conn3x`, `Conn3x\packages`} {
		got := strings.TrimSpace(run(t, c, `param($A) (Get-Acl -LiteralPath (Join-Path $env:ProgramData $A.d)).GetSecurityDescriptorSddlForm('Access')`, map[string]any{"d": d}).Text)
		if got != "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" {
			t.Errorf("%s: %s", d, got)
		}
	}
}

// A package that asks for a restart reports it, and leaves the need where
// windows_reboot looks.
func TestPackageAsksForReboot(t *testing.T) {
	c := connect(t)
	ctx := context.Background()
	clearRebootMarker(t, c)
	m := buildMSI(t, c, tempDir(t, c), true)
	restart, err := windows.ApplyPackage(ctx, c, windows.Package{ProductCode: m.Code, Source: m.Path, SHA256: m.SHA256}, 10*time.Minute)
	if err != nil || !restart {
		t.Fatalf("restart %v, %v", restart, err)
	}
	if pending, err := windows.PendingReboot(ctx, c); err != nil || !pending {
		t.Errorf("pending = %v, %v", pending, err)
	}
	// Only the marker is volatile: an ordinary key still fits beside it.
	res := run(t, c, `try { $k = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\Conn3x\c3stable'); $k.Close(); [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey('SOFTWARE\Conn3x\c3stable'); 'stable' } catch { $_.Exception.Message }`, nil)
	if got := strings.TrimSpace(res.Text); got != "stable" {
		t.Errorf("SOFTWARE\\Conn3x: %s", got)
	}
}

func TestPackageFromURL(t *testing.T) {
	c := connect(t)
	ctx := context.Background()
	p := windows.Package{ProductCode: sevenZipCode, URL: sevenZipURL, SHA256: sevenZipSum}
	t.Cleanup(func() {
		_, _ = windows.ApplyPackage(context.Background(), c, windows.Package{ProductCode: sevenZipCode, Absent: true}, 10*time.Minute)
	})
	if _, err := windows.ApplyPackage(ctx, c, p, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if ok, _ := windows.PackageInstalled(ctx, c, sevenZipCode); !ok {
		t.Error("7-Zip isn't listed as installed")
	}
	// The same address with one hex digit of the hash wrong installs nothing.
	if _, err := windows.ApplyPackage(ctx, c, windows.Package{ProductCode: sevenZipCode, Absent: true}, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	p.SHA256 = "f" + sevenZipSum[1:]
	if _, err := windows.ApplyPackage(ctx, c, p, 10*time.Minute); err == nil {
		t.Error("a mismatched download installed")
	}
	// A missing file says so, with its HTTP status.
	missing := windows.Package{ProductCode: sevenZipCode, URL: sevenZipURL + ".missing", SHA256: sevenZipSum}
	if _, err := windows.ApplyPackage(ctx, c, missing, 10*time.Minute); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Errorf("missing file: %v", err)
	}
	// The 1.9 MiB package is over a 1 MiB cap, and stops there.
	p.SHA256, p.MaxSizeMB = sevenZipSum, 1
	if _, err := windows.ApplyPackage(ctx, c, p, 10*time.Minute); err == nil || !strings.Contains(err.Error(), "max_size_mb") {
		t.Errorf("over the cap: %v", err)
	}
	if ok, _ := windows.PackageInstalled(ctx, c, sevenZipCode); ok {
		t.Error("installed over the cap")
	}
}

// TestPackageRebootFlow is the run that stops between an install that wants a
// reboot and the reboot step: the next plan still has the reboot.
func TestPackageRebootFlow(t *testing.T) {
	bin := os.Getenv("CONN3X_WIN_BIN")
	if bin == "" || os.Getenv("CONN3X_WIN_REBOOT") == "" {
		t.Skip("needs CONN3X_WIN_BIN and CONN3X_WIN_REBOOT")
	}
	c := connect(t)
	m := buildMSI(t, c, tempDir(t, c), true)
	dir := t.TempDir()
	key := env(t, "CONN3X_WIN_KEY")
	if abs, err := filepath.Abs(key); err == nil {
		key = abs
	}
	write := func(boom bool) {
		t.Helper()
		fail := ""
		if boom {
			fail = `
  step "boom" {
    windows_powershell {
      script  = "throw 'stopped on purpose'"
      creates = "C:\\conn3x-never-there"
    }
  }`
		}
		src := fmt.Sprintf(`
circuit "win" {
  hosts = { vm = %[1]q }
  ssh {
    user             = %[2]q
    private_key_file = %[3]q
    host_key         = %[4]q
    become           = true
  }
  step "pkg" {
    windows_package {
      product_code = %[5]q
      source       = %[6]q
      sha256       = %[7]q
    }
  }%[8]s
  step "restart_if_needed" {
    windows_reboot {
      only_if_pending = true
    }
  }
}
`, env(t, "CONN3X_WIN_HOST"), env(t, "CONN3X_WIN_USER"), key, env(t, "CONN3X_WIN_HOST_KEY"), m.Code, m.Path, m.SHA256, fail)
		if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tool := func(args ...string) (string, int) {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return string(out), ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(out), 0
	}
	write(true)
	if out, code := tool("init", "-no-color"); code != 0 {
		t.Fatal(out)
	}
	// First run: the install asks for a reboot, then the run stops.
	if out, code := tool("apply", "-no-color", "-input=false", "-auto-approve"); code == 0 || !strings.Contains(out, "stopped on purpose") {
		t.Fatalf("apply: exit %d\n%s", code, out)
	}
	if ok, _ := windows.PackageInstalled(context.Background(), c, m.Code); !ok {
		t.Fatal("the package didn't install")
	}
	// The next plan has the reboot that was missed.
	write(false)
	out, code := tool("plan", "-no-color", "-input=false", "-detailed-exitcode")
	if code != 2 || !strings.Contains(out, "restart_if_needed") {
		t.Fatalf("plan after the stopped run: exit %d\n%s", code, out)
	}
	boot, _ := windows.BootID(context.Background(), c)
	if out, code := tool("apply", "-no-color", "-input=false", "-auto-approve"); code != 0 {
		t.Fatalf("apply: exit %d\n%s", code, out)
	}
	c = connect(t)
	if after, _ := windows.BootID(context.Background(), c); after == boot {
		t.Error("no reboot happened")
	}
	if pending, _ := windows.PendingReboot(context.Background(), c); pending {
		t.Error("still pending after the reboot")
	}
	if out, code := tool("plan", "-no-color", "-input=false", "-detailed-exitcode"); code != 0 {
		t.Errorf("plan after the reboot: exit %d\n%s", code, out)
	}
}

// 7-Zip 26.06's EXE installer, from 7-zip.org. Its installer makes the
// Uninstall key 7-Zip, with a QuietUninstallString of Uninstall.exe /S, and
// that uninstaller copies itself to a temp folder, starts the copy and exits.
const (
	sevenZipEXEURL = "https://www.7-zip.org/a/7z2606-x64.exe"
	sevenZipEXESum = "9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec"
	sevenZipEXEKey = "7-Zip"
)

// TestPackageEXEFlow installs 7-Zip's EXE build silently through the binary,
// checks the next plan is empty, and removes it with state = "absent". Before
// that, a wrong SHA-256 must keep the file from ever running. Every phase is
// logged and bounded well inside the job's limit, so a hang shows where it
// stopped: the whole test has 25 minutes, each module call 4 and each step 5.
func TestPackageEXEFlow(t *testing.T) {
	f := newFlow(t)
	c := connect(t)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	const call = 4 * time.Minute
	phase := func(what string) {
		t.Helper()
		if ctx.Err() != nil {
			t.Fatalf("out of time before %s", what)
		}
		t.Logf("%s: %s", time.Now().UTC().Format("15:04:05"), what)
	}
	// What is running from 7-Zip, Conn3x's staging or a temp folder, for a
	// failure to show what an installer left behind.
	procs := func() string {
		res, err := ps.User(context.Background(), c, `Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match '7z|Uninst|Conn3x\\packages' } | ForEach-Object { "$($_.ProcessId) $($_.ParentProcessId) $($_.CommandLine)" }`, nil, time.Minute)
		if err != nil {
			return err.Error()
		}
		return res.Text
	}
	// Its own folder, with no space, which 7-Zip's /D= can't take quoted.
	dir := `C:\c3x7z` + suffix()
	exists := func(p string) bool {
		t.Helper()
		return strings.TrimSpace(run(t, c, `param($A) Test-Path -LiteralPath $A.p`, map[string]any{"p": p}).Text) == "True"
	}
	remove := windows.Package{ProductCode: sevenZipEXEKey, Type: "exe", Absent: true}
	t.Cleanup(func() {
		_, _ = windows.ApplyPackage(context.Background(), c, remove, 3*time.Minute)
		_, _ = ps.User(context.Background(), c, `param($A) if ([IO.Directory]::Exists($A.d)) { [IO.Directory]::Delete($A.d, $true) }`, map[string]any{"d": dir}, time.Minute)
		// 7-Zip's uninstaller runs from a copy in %TEMP%\7z<hex> and has
		// Windows delete it at the next boot. That pending rename made a
		// later windows_reboot step restart the runner (#2274), so drop
		// those entries, pairs of source and target, and the copies. Only
		// deletes (an empty target) under this user's own %TEMP% go; the
		// source is stored as \??\C:\..., sometimes after a *1 flag, and
		// the key is only written back when something was dropped.
		_, _ = ps.User(context.Background(), c, `$k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
$v = (Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).PendingFileRenameOperations
if ($null -eq $v) { return }
$v = @($v)
$re = '^(\*\d+)?(\\\?\?\\)?' + [regex]::Escape($env:TEMP.TrimEnd('\')) + '\\7z[0-9A-F]+(\\Uninst\.exe)?$'
$keep = @(for ($i = 0; $i -lt $v.Count; $i += 2) {
  if ($v[$i] -match $re -and -not $v[$i + 1]) { Remove-Item -LiteralPath ($v[$i] -replace '^(\*\d+)?(\\\?\?\\)?', '') -Recurse -Force -ErrorAction SilentlyContinue }
  else { [string]$v[$i]; [string]$v[$i + 1] }
})
if ($keep.Count -eq $v.Count) { return }
if ($keep.Count) { Set-ItemProperty -LiteralPath $k -Name PendingFileRenameOperations -Value ([string[]]$keep) -Type MultiString }
else { Remove-ItemProperty -LiteralPath $k -Name PendingFileRenameOperations }`, nil, time.Minute)
	})
	// Registered last, so it runs first: before the clean-up changes what runs.
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("processes at the failure:\n%s", procs())
		}
	})
	// The runner image may come with 7-Zip, under the same key; it goes first,
	// through the same removal.
	phase("removing any 7-Zip the image has")
	if _, err := windows.ApplyPackage(ctx, c, remove, call); err != nil {
		t.Fatalf("removing the image's 7-Zip: %v", err)
	}
	if ok, err := windows.PackageInstalled(ctx, c, sevenZipEXEKey); err != nil || ok {
		t.Fatalf("7-Zip before the test: %v, %v", ok, err)
	}

	// A wrong SHA-256: had the file run, /S would have installed it into dir.
	phase("a wrong SHA-256")
	wrong := windows.Package{ProductCode: sevenZipEXEKey, URL: sevenZipEXEURL, SHA256: "f" + sevenZipEXESum[1:], Arguments: []string{"/S", "/D=" + dir}}
	if _, err := windows.ApplyPackage(ctx, c, wrong, call); err == nil || !strings.Contains(err.Error(), "nothing was installed") {
		t.Fatalf("wrong SHA-256: %v", err)
	}
	if ok, _ := windows.PackageInstalled(ctx, c, sevenZipEXEKey); ok || exists(dir) {
		t.Fatalf("a file with the wrong SHA-256 ran: listed %v, %s there %v", ok, dir, exists(dir))
	}
	if got := strings.TrimSpace(run(t, c, `@(Get-ChildItem -LiteralPath (Join-Path $env:ProgramData 'Conn3x\packages') -Force).Count`, nil).Text); got != "0" {
		t.Errorf("%s files left in the staging folder", got)
	}

	// Installed silently, then in sync.
	f.write(fmt.Sprintf(`step "seven_zip" {
    windows_package {
      product_code = %q
      url          = %q
      sha256       = %q
      arguments    = ["/S", %q]
      timeout      = "5m"
    }
  }`, sevenZipEXEKey, sevenZipEXEURL, sevenZipEXESum, "/D="+dir))
	phase("init")
	f.expect(0, "init")
	phase("plan the install")
	f.expect(2, "plan", "-detailed-exitcode")
	phase("apply the install")
	f.expect(0, "apply", "-auto-approve")
	phase("plan again")
	if out := f.expect(0, "plan", "-detailed-exitcode"); !strings.Contains(out, "No changes.") {
		t.Errorf("second plan:\n%s", out)
	}
	if ok, _ := windows.PackageInstalled(ctx, c, sevenZipEXEKey); !ok || !exists(dir+`\7z.exe`) {
		t.Fatalf("after the install: listed %v, 7z.exe there %v", ok, exists(dir+`\7z.exe`))
	}
	// The installer's own folder in packages went with it.
	if got := strings.TrimSpace(run(t, c, `@(Get-ChildItem -LiteralPath (Join-Path $env:ProgramData 'Conn3x\packages') -Force).Count`, nil).Text); got != "0" {
		t.Errorf("%s entries left in the staging folder after the install", got)
	}

	// Removed with the key's QuietUninstallString, then in sync.
	f.write(fmt.Sprintf(`step "seven_zip" {
    windows_package {
      product_code = %q
      type         = "exe"
      state        = "absent"
      timeout      = "5m"
    }
  }`, sevenZipEXEKey))
	phase("plan the removal")
	f.expect(2, "plan", "-detailed-exitcode")
	phase("apply the removal")
	f.expect(0, "apply", "-auto-approve")
	phase("plan after the removal")
	if out := f.expect(0, "plan", "-detailed-exitcode"); !strings.Contains(out, "No changes.") {
		t.Errorf("plan after the removal:\n%s", out)
	}
	if ok, _ := windows.PackageInstalled(ctx, c, sevenZipEXEKey); ok || exists(dir+`\7z.exe`) {
		t.Errorf("after the removal: listed %v, 7z.exe there %v", ok, exists(dir+`\7z.exe`))
	}
	phase("done")
}

// TestPackageEXETimeout runs an "installer" that never finishes, cmd.exe
// running ping, with a short timeout. The step fails at its deadline with
// its own message, and the job stops cmd.exe and the ping it started too.
func TestPackageEXETimeout(t *testing.T) {
	c := connect(t)
	dir := tempDir(t, c)
	src := dir + `\hang.exe`
	sum := strings.TrimSpace(run(t, c, `param($A) Copy-Item -LiteralPath (Join-Path $env:WINDIR 'System32\cmd.exe') -Destination $A.p; (Get-FileHash -LiteralPath $A.p -Algorithm SHA256).Hash.ToLowerInvariant()`, map[string]any{"p": src}).Text)
	pings := func() string {
		t.Helper()
		return strings.TrimSpace(run(t, c, `@(Get-CimInstance Win32_Process -Filter "Name = 'PING.EXE'" | Where-Object { $_.CommandLine -match '-n 601 ' }).Count`, nil).Text)
	}
	t.Cleanup(func() {
		_, _ = ps.User(context.Background(), c, `Get-CimInstance Win32_Process -Filter "Name = 'PING.EXE'" | Where-Object { $_.CommandLine -match '-n 601 ' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }`, nil, time.Minute)
	})
	p := windows.Package{ProductCode: "Conn3xHang" + suffix(), Source: src, SHA256: sum, Arguments: []string{"/c", "ping -n 601 127.0.0.1"}}
	start := time.Now()
	_, err := windows.ApplyPackage(context.Background(), c, p, 40*time.Second)
	t.Logf("failed after %s: %v", time.Since(start).Round(time.Second), err)
	if err == nil || !strings.Contains(err.Error(), "still running at the step's timeout") {
		t.Fatalf("err = %v", err)
	}
	if n := pings(); n != "0" {
		t.Errorf("%s pings the installer started are still running", n)
	}
	// With no time left, nothing starts.
	if _, err := windows.ApplyPackage(context.Background(), c, p, 10*time.Second); err == nil || !strings.Contains(err.Error(), "no time was left") {
		t.Errorf("a 10s timeout: %v", err)
	}
}
