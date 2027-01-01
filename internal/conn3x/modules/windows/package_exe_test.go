// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package windows

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// splitArgv is CommandLineToArgvW's reading of the arguments after the
// program: what an installer built with the C runtime sees.
func splitArgv(s string) []string {
	out := []string{}
	i := 0
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			return out
		}
		var b strings.Builder
		quoted := false
		for i < len(s) && (quoted || (s[i] != ' ' && s[i] != '\t')) {
			switch c := s[i]; c {
			case '\\':
				n := 0
				for i < len(s) && s[i] == '\\' {
					n++
					i++
				}
				if i < len(s) && s[i] == '"' {
					b.WriteString(strings.Repeat(`\`, n/2))
					if n%2 == 1 {
						b.WriteByte('"')
						i++
					}
				} else {
					b.WriteString(strings.Repeat(`\`, n))
				}
			case '"':
				if quoted && i+1 < len(s) && s[i+1] == '"' {
					b.WriteByte('"')
					i += 2
					continue
				}
				quoted = !quoted
				i++
			default:
				b.WriteByte(c)
				i++
			}
		}
		out = append(out, b.String())
	}
}

// Each argument comes back whole, whatever it holds.
func TestCommandLineRoundTrips(t *testing.T) {
	args := []string{
		`/S`, `/D=C:\7-Zip`, `two words`, `say "hi"`, `C:\Program Files\X\`, `a\"b`, `a\\"b`, `trailing\\`,
		`$(New-Item C:\m)`, "`whoami`", `; calc`, `& calc`, `| calc`, `%PATH%`, `'single'`, ``, `"`, `\`, `\\`, `" /evil "`,
		`ünïcödé 名前`, `--opt=a b`, `/LOG="C:\l og.txt"`, "\u00a0nbsp",
	}
	line, err := commandLine("arguments", args)
	if err != nil {
		t.Fatal(err)
	}
	if got := splitArgv(line); !reflect.DeepEqual(got, args) {
		t.Errorf("line %s\nsplit back as %q", line, got)
	}
	// Arguments with nothing to quote go as they are, as installers that read
	// their own command line, such as NSIS with /D=, expect.
	for in, want := range map[string]string{
		`/S`:                  `/S`,
		`/D=C:\7-Zip`:         `/D=C:\7-Zip`,
		`C:\dir\`:             `C:\dir\`,
		`two words`:           `"two words"`,
		`C:\Program Files\X\`: `"C:\Program Files\X\\"`,
		`say "hi"`:            `"say \"hi\""`,
		`a\"b`:                `"a\\\"b"`,
		``:                    `""`,
		`$x;&|%P%`:            `$x;&|%P%`,
	} {
		if got, _ := commandLine("arguments", []string{in}); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
	for _, bad := range []string{"a\nb", "a\rb", "a\x00b", "tab\x1b", "\x7f", "\u0085", "\xff"} {
		if _, err := commandLine("arguments", []string{"/S", bad}); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
	if _, err := commandLine("arguments", []string{strings.Repeat("a", maxLine+1)}); err == nil {
		t.Error("an over-long line was accepted")
	}
}

func TestUninstallCommand(t *testing.T) {
	type want struct{ program, line, msi string }
	for name, c := range map[string]struct {
		quiet, uninstall string
		extra            []string
		want             want
	}{
		"quiet quoted":         {quiet: `"C:\Program Files\7-Zip\Uninstall.exe" /S`, want: want{`C:\Program Files\7-Zip\Uninstall.exe`, `/S`, ""}},
		"quiet wins":           {quiet: `"C:\p\u.exe" /S`, uninstall: `"C:\p\u.exe"`, extra: []string{"/X"}, want: want{`C:\p\u.exe`, `/S`, ""}},
		"uninstall plus extra": {uninstall: `"C:\Program Files\N++\uninstall.exe"`, extra: []string{"/S", "a b"}, want: want{`C:\Program Files\N++\uninstall.exe`, `/S "a b"`, ""}},
		"own args kept":        {uninstall: `"C:\p\u.exe" /mode=x`, extra: []string{"/S"}, want: want{`C:\p\u.exe`, `/mode=x /S`, ""}},
		"unquoted spaces":      {uninstall: `C:\Program Files\App\uninst.exe /x`, extra: []string{"/S"}, want: want{`C:\Program Files\App\uninst.exe`, `/x /S`, ""}},
		"unquoted bare":        {quiet: `C:\App\uninst.exe`, want: want{`C:\App\uninst.exe`, ``, ""}},
		"exe in a folder name": {quiet: `C:\a.exe.d\u.exe /S`, want: want{`C:\a.exe.d\u.exe`, `/S`, ""}},
		"padded":               {quiet: `  "C:\p\u.exe"   /S  `, want: want{`C:\p\u.exe`, `/S`, ""}},
		"msiexec x":            {quiet: `MsiExec.exe /X{23170f69-40c1-2702-2409-000001000000} /qb`, want: want{"", "", "{23170F69-40C1-2702-2409-000001000000}"}},
		"msiexec i":            {uninstall: `MsiExec.exe /I{23170F69-40C1-2702-2409-000001000000}`, extra: []string{"/S"}, want: want{"", "", "{23170F69-40C1-2702-2409-000001000000}"}},
		"msiexec path":         {quiet: `"C:\Windows\SysWOW64\msiexec.exe" /x {23170F69-40C1-2702-2409-000001000000}`, want: want{"", "", "{23170F69-40C1-2702-2409-000001000000}"}},
		"msiexec bare":         {quiet: `msiexec /x{23170F69-40C1-2702-2409-000001000000}`, want: want{"", "", "{23170F69-40C1-2702-2409-000001000000}"}},
		"growing rune":         {quiet: `C:\ȺȺ\a.exe /S`, want: want{`C:\ȺȺ\a.exe`, `/S`, ""}},
		"growing rune quoted":  {quiet: `"C:\ȺȺȺ\u.EXE" /S`, want: want{`C:\ȺȺȺ\u.EXE`, `/S`, ""}},
		"shrinking rune":       {quiet: `C:\ẞ\İı\a.Exe /S x.exe`, want: want{`C:\ẞ\İı\a.Exe`, `/S x.exe`, ""}},
		"kelvin in a folder":   {quiet: `C:\K\a.exe /S`, want: want{"C:\\K\\a.exe", `/S`, ""}},
		"long s isn't s":       {quiet: "\"C:\\x\\mſiexec.exe\" /x{23170F69-40C1-2702-2409-000001000000}", want: want{"C:\\x\\mſiexec.exe", "/x{23170F69-40C1-2702-2409-000001000000}", ""}},
		"cmd chars stay args":  {quiet: `"C:\p\u.exe" /S & calc | x %PATH% $(y)`, want: want{`C:\p\u.exe`, `/S & calc | x %PATH% $(y)`, ""}},
	} {
		p, l, m, err := uninstallCommand(c.quiet, c.uninstall, c.extra)
		if got := (want{p, l, m}); err != nil || got != c.want {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	// A long command is quoted in an error, but not all of it.
	if _, _, _, err := uninstallCommand(`"C:\p\u.bat" `+strings.Repeat("x", 5000), "", nil); err == nil || len(err.Error()) > 400 {
		t.Errorf("long command: %d characters", len(err.Error()))
	}
	if _, _, _, err := uninstallCommand(`C:\p\`+strings.Repeat("ȺȺ", 3000), "", nil); err == nil || len(err.Error()) > 1000 {
		t.Errorf("long command without .exe: %v", err)
	}
	for name, c := range map[string]struct {
		quiet, uninstall string
		extra            []string
		why              string
	}{
		"neither":              {uninstall: `"C:\p\u.exe"`, why: "no QuietUninstallString"},
		"empty":                {extra: []string{"/S"}, why: "no UninstallString"},
		"relative":             {quiet: `uninst.exe /S`, why: "absolute path"},
		"quoted relative":      {quiet: `"..\u.exe" /S`, why: "absolute path"},
		"unc":                  {quiet: `"\\srv\share\u.exe" /S`, why: "absolute path"},
		"device":               {quiet: `"\\?\C:\u.exe" /S`, why: "absolute path"},
		"env var":              {quiet: `"%ProgramFiles%\u.exe" /S`, why: "absolute path"},
		"cmd":                  {quiet: `cmd /c del C:\x`, why: "where the program ends"},
		"no exe":               {quiet: `C:\Program Files\App\uninst /S`, why: "where the program ends"},
		"open quote":           {quiet: `"C:\p\u.exe /S`, why: "out of place"},
		"glued quote":          {quiet: `"C:\p\u.exe"/S`, why: "out of place"},
		"newline":              {quiet: "\"C:\\p\\u.exe\" /S\r\ncalc", why: "control character"},
		"msiexec no code":      {quiet: `MsiExec.exe /X`, why: "no /X or /I"},
		"msiexec other":        {quiet: `msiexec.exe /fa {23170F69-40C1-2702-2409-000001000000}`, why: "no /X or /I"},
		"kelvin isn't k":       {quiet: "msieKec /x{23170F69-40C1-2702-2409-000001000000}", why: "where the program ends"},
		"kelvin exe":           {quiet: "\"C:\\p\\u.exK\" /S", why: "must be an .exe"},
		"growing rune, no exe": {quiet: `C:\ȺȺ\ȺȺȺȺ.ex /S`, why: "where the program ends"},
		"msiexec space":        {quiet: `"C:\Windows\System32\msiexec.exe " /x {23170F69-40C1-2702-2409-000001000000}`, why: "space or a dot"},
		"msiexec dot":          {quiet: `"C:\Windows\System32\msiexec.exe." /x {23170F69-40C1-2702-2409-000001000000}`, why: "space or a dot"},
		"program dot":          {quiet: `"C:\p\u.exe." /S`, why: "space or a dot"},
		"cmd file":             {quiet: `"C:\p\uninstall.cmd" /S & calc`, why: "must be an .exe"},
		"bat file":             {quiet: `"C:\p\u.bat"`, why: "must be an .exe"},
		"com file":             {quiet: `"C:\p\u.com" /S`, why: "must be an .exe"},
		"ps1 file":             {quiet: `"C:\p\u.ps1"`, why: "must be an .exe"},
		"no extension":         {quiet: `"C:\p\uninst" /S`, why: "must be an .exe"},
		"stream":               {quiet: `"C:\p\u.bat:x.exe" /S`, why: "must be an .exe"},
		"bad char in path":     {quiet: `C:\p|q\u.exe /S`, why: "absolute path"},
	} {
		if _, _, _, err := uninstallCommand(c.quiet, c.uninstall, c.extra); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, want %q", name, err, c.why)
		}
	}
}

func TestPackageValidateEXE(t *testing.T) {
	for name, p := range map[string]Package{
		"by extension": {ProductCode: "7-Zip", URL: "https://www.7-zip.org/a/7z2606-x64.exe?x=1", SHA256: goodSum, Arguments: []string{"/S"}},
		"by source":    {ProductCode: "Notepad++", Source: `C:\pkgs\npp.EXE`, SHA256: goodSum},
		"by type":      {ProductCode: "{23170F69-40C1-2702-2409-000001000000}", Type: "exe", URL: "https://e/download?id=7", SHA256: goodSum},
		"absent":       {ProductCode: "Mozilla Firefox 120.0 (x64 en-US)", Type: "exe", Absent: true, UninstallArguments: []string{"/S"}},
		"unicode":      {ProductCode: "名前 ünï", Type: "exe", Absent: true},
		"longest":      {ProductCode: strings.Repeat("a", 255), Type: "exe", Absent: true},
		"codes":        {ProductCode: "x", Type: "exe", Absent: true, SuccessExitCodes: []int{0, 1, -2147024891}},
		"msi type":     {ProductCode: "{23170F69-40C1-2702-2409-000001000000}", Type: "msi", Source: `C:\a.exe`, SHA256: goodSum},
	} {
		if err := p.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// huge is past what an int32 holds, set at run time: on a 32-bit build
	// no int is, so the case doesn't run there.
	huge := int64(1) << 40
	for name, p := range map[string]Package{
		"backslash":        {ProductCode: `7-Zip\..\Other`, Type: "exe", Absent: true},
		"lone backslash":   {ProductCode: `\`, Type: "exe", Absent: true},
		"empty":            {ProductCode: "", Type: "exe", Absent: true},
		"newline":          {ProductCode: "a\nb", Type: "exe", Absent: true},
		"nul":              {ProductCode: "a\x00", Type: "exe", Absent: true},
		"too long":         {ProductCode: strings.Repeat("a", 256), Type: "exe", Absent: true},
		"too long, astral": {ProductCode: strings.Repeat("😀", 128), Type: "exe", Absent: true},
		"bad utf-8":        {ProductCode: "a\xffb", Type: "exe", Absent: true},
		"name without exe": {ProductCode: "7-Zip", URL: "https://e/a.msi", SHA256: goodSum},
		"unknown type":     {ProductCode: "7-Zip", Type: "EXE", Absent: true},
		"msi arguments":    {ProductCode: "{23170F69-40C1-2702-2409-000001000000}", URL: "https://e/a.msi", SHA256: goodSum, Arguments: []string{"/S"}},
		"msi uninstall":    {ProductCode: "{23170F69-40C1-2702-2409-000001000000}", Absent: true, UninstallArguments: []string{"/S"}},
		"exe properties":   {ProductCode: "x", URL: "https://e/a.exe", SHA256: goodSum, Properties: map[string]string{"A": "1"}},
		"newline argument": {ProductCode: "x", URL: "https://e/a.exe", SHA256: goodSum, Arguments: []string{"/S\r\n/X"}},
		"newline uninst":   {ProductCode: "x", Type: "exe", Absent: true, UninstallArguments: []string{"\n"}},
		"exe no sha":       {ProductCode: "x", URL: "https://e/a.exe"},
		"huge exit code":   {ProductCode: "x", Type: "exe", Absent: true, SuccessExitCodes: []int{int(huge)}},
	} {
		if name == "huge exit code" && strconv.IntSize < 64 {
			continue
		}
		if p.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestApplyPackageEXE(t *testing.T) {
	f := &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{"restart": false}}}}
	p := Package{ProductCode: "7-Zip", URL: "https://e/7z.exe", SHA256: goodSum, Arguments: []string{"/S", `/D=C:\Program Files\7 "Zip"`}, SuccessExitCodes: []int{0, 2}}
	if _, err := ApplyPackage(context.Background(), f, p, time.Minute); err != nil {
		t.Fatal(err)
	}
	a := f.sent[0]["args"].(map[string]any)
	if a["exe"] != true || a["present"] != true || a["product_code"] != "7-Zip" || a["line"] != `/S "/D=C:\Program Files\7 \"Zip\""` || a["properties"] != nil ||
		!reflect.DeepEqual(a["success"], []any{float64(0), float64(2)}) || a["sha256"] != goodSum {
		t.Errorf("sent %v", a)
	}

	// Removal reads the key, then runs what it says, with no shell.
	f = &fake{answers: []map[string]any{
		{"ok": true, "value": map[string]any{"installed": true, "quiet": "", "uninstall": `"C:\Program Files\7-Zip\Uninstall.exe"`}},
		{"ok": true, "value": map[string]any{"restart": true}},
	}}
	restart, err := ApplyPackage(context.Background(), f, Package{ProductCode: "7-Zip", Type: "exe", Absent: true, UninstallArguments: []string{"/S"}}, time.Minute)
	if err != nil || !restart {
		t.Fatalf("%v, %v", restart, err)
	}
	if r := f.sent[0]["args"].(map[string]any); r["code"] != "7-Zip" {
		t.Errorf("read %v", r)
	}
	if a := f.sent[1]["args"].(map[string]any); a["program"] != `C:\Program Files\7-Zip\Uninstall.exe` || a["line"] != "/S" || a["msi"] != "" || a["present"] != false || !reflect.DeepEqual(a["success"], []any{float64(0)}) {
		t.Errorf("sent %v", a)
	}

	// An uninstall command it won't run never reaches the apply.
	f = &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{"installed": true, "quiet": `cmd.exe /c rd /s /q C:\`}}}}
	if _, err := ApplyPackage(context.Background(), f, Package{ProductCode: "x", Type: "exe", Absent: true}, time.Minute); err == nil || len(f.sent) != 1 {
		t.Errorf("ran an uninstall with a relative program: %v", err)
	}
	f = &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{"installed": true, "uninstall": `"C:\p\u.exe"`}}}}
	if err := PackageRemovable(context.Background(), f, Package{ProductCode: "x", Type: "exe", Absent: true}); err == nil || !strings.Contains(err.Error(), "uninstall_arguments") {
		t.Errorf("removable with neither: %v", err)
	}
	// Not installed: nothing to run.
	f = &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{"installed": false}}}}
	if _, err := ApplyPackage(context.Background(), f, Package{ProductCode: "x", Type: "exe", Absent: true}, time.Minute); err != nil || len(f.sent) != 1 {
		t.Errorf("%v, sent %d", err, len(f.sent))
	}
	// An MSI is never read for removal, and the product code goes to msiexec.
	f = &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{"restart": false}}}}
	if err := PackageRemovable(context.Background(), f, Package{ProductCode: "{23170F69-40C1-2702-2409-000001000000}", Absent: true}); err != nil || len(f.sent) != 0 {
		t.Errorf("an MSI was read: %v", err)
	}
	if _, err := ApplyPackage(context.Background(), f, Package{ProductCode: "{23170f69-40c1-2702-2409-000001000000}", Absent: true}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if a := f.sent[0]["args"].(map[string]any); a["msi"] != "{23170F69-40C1-2702-2409-000001000000}" || a["exe"] != false || a["program"] != nil {
		t.Errorf("sent %v", a)
	}
}

// What only a Windows host can run, pinned as text here: the read leaves
// %VAR% in a command for Go to refuse, and an EXE stages in a folder made
// new (FILE_CREATE, a folder) with only the admins' rules, removed after.
func TestPackageScriptsPinned(t *testing.T) {
	read := script("read_package.ps1").Body
	if n := strings.Count(read, ".GetValue("); n != 2 || strings.Count(read, "'DoNotExpandEnvironmentNames')") != n {
		t.Errorf("read_package.ps1 reads a value with its %%VAR%% expanded:\n%s", read)
	}
	apply := script("apply_package.ps1").Body
	for _, want := range []string{
		"$script:folder = $sub",
		// A read-only leftover is deleted too, and a staged file another
		// run's cleanup took is reported as that (#2271).
		"SetFileInformationByHandle(h, 21, buf, 4)",
		`if (-not $read) { throw "another run removed the staged $what; run again" }`,
	} {
		if !strings.Contains(apply, want) {
			t.Errorf("apply_package.ps1 lacks %s", want)
		}
	}
	// Leftovers in staging are listed and cleared through handles that stop
	// at a link, eight levels deep, never by a recursive delete by path (#2248).
	if !strings.Contains(apply, "foreach ($n in [Conn3xFs]::List($pkgs)) { if ($n -ne $leaf -and $n -ne $name) { Clear-In $pkgs $n 8 } }") ||
		!strings.Contains(apply, "foreach ($n in [Conn3xFs]::List($h)) { Clear-In $h $n ($depth - 1) }") ||
		strings.Contains(apply, "GetDirectories(") || strings.Contains(apply, "Delete($f, $true)") {
		t.Errorf("apply_package.ps1 clears leftover staging folders by path")
	}
}

// The script's own deadline comes before the connection's, with room to
// stop the installer and report.
func TestInstallerWait(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{
		30 * time.Minute: 29 * time.Minute,
		5 * time.Minute:  4 * time.Minute,
		2 * time.Minute:  96 * time.Second,
		time.Minute:      45 * time.Second,
		20 * time.Second: 5 * time.Second,
		10 * time.Second: 0,
	} {
		if got := installerWait(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	f := &fake{answers: []map[string]any{{"ok": true, "value": map[string]any{"restart": false}}}}
	if _, err := ApplyPackage(context.Background(), f, Package{ProductCode: "{23170F69-40C1-2702-2409-000001000000}", Absent: true}, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := f.sent[0]["args"].(map[string]any)["wait_ms"]; got != float64(9*60*1000) {
		t.Errorf("wait_ms %v", got)
	}
}

// Invoke-Program runs the installer in a job of its own, with no handles
// of the session's, waits only until the deadline, and then stops exactly
// the job. The staging folder is held without DELETE.
func TestInvokeProgramBounded(t *testing.T) {
	body := script("apply_package.ps1").Body
	for _, want := range []string{
		// Suspended and detached, inheriting nothing, null standard handles.
		"CreateProcessW(exe, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x4 | 0x8, IntPtr.Zero, null, ref si, out pi)",
		"Flags = 0x100 }",
		// In the job before it runs a line.
		"if (!AssignProcessToJobObject(j.job, pi.Process)) {",
		"TerminateJobObject(job, 1); WaitForSingleObject(process, 5000);",
		"if ((Get-Left) -lt 1000) { throw",
		"$script:job.get_ExitCode()",
		"if (-not $script:job.Wait((Get-Left))) {",
		"[int][Math]::Min([double][int]::MaxValue, [Math]::Max(0.0,",
		"the Windows Installer service may still finish or roll back",
		"if ($until -gt $deadline) { $until = $deadline }",
		"[DateTime]::UtcNow -ge $deadline) { $script:job.Kill() }",
		"$sub = [Conn3xFs]::OpenIn($pkgs, $name, 0x20081, 3, 2, 1, $own.GetSecurityDescriptorBinaryForm())",
		"$gone = [Conn3xFs]::OpenIn($pkgs, $name, 0x10080, 7, 1, 1, $null)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("apply_package.ps1 lacks %s", want)
		}
	}
	// The ResumeThread comes after the job is joined.
	if strings.Index(body, "ResumeThread(pi.Thread);") < strings.Index(body, "if (!AssignProcessToJobObject(j.job, pi.Process)) {") {
		t.Error("the installer runs before it joins its job")
	}
	for _, bad := range []string{"$script:job.ExitCode", "WaitForExit(", "ReadToEnd", "ParentProcessId", "Stop-Process", "Diagnostics.Process", "KILL_ON_JOB_CLOSE", "0x2000"} {
		if strings.Contains(body, bad) {
			t.Errorf("apply_package.ps1 has %s", bad)
		}
	}
}
