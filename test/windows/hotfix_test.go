// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build windowshost

package windowshost

import (
	"context"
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
	s, err := windows.ReadHotfix(ctx, c, kb)
	if err != nil || !s.Installed {
		t.Errorf("%s: %+v, %v", kb, s, err)
	}
	t.Logf("%s reads as %+v", kb, s)
	if s, err := windows.ReadHotfix(ctx, c, "KB19999999"); err != nil || s.Installed || len(s.Packages) != 0 {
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
		_, err := windows.ApplyHotfix(ctx, c, windows.Hotfix{KB: "KB19999999", Source: src, SHA256: tc.sha}, 3*time.Minute)
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "nothing was installed") {
			t.Errorf("%s: %v", tc.name, err)
		}
		if got := staged(); got != "0" {
			t.Errorf("%s: %s entries left in the staging folder", tc.name, got)
		}
	}
}

// TestHotfixInstallOnEC2 installs a real .msu on a host that's behind, and
// reboots it, which no CI runner can do. Run it by hand against a Windows
// Server 2022 instance on AWS EC2, as the other reboot tests are:
//
//	CONN3X_WIN_BIN, CONN3X_WIN_HOST, CONN3X_WIN_USER, CONN3X_WIN_KEY,
//	CONN3X_WIN_HOST_KEY and CONN3X_WIN_REBOOT, as for TestPackageRebootFlow;
//	CONN3X_HOTFIX_KB, CONN3X_HOTFIX_URL and CONN3X_HOTFIX_SHA256 for an .msu
//	from the Microsoft Update Catalog the host doesn't have yet;
//	CONN3X_HOTFIX_REMOVE=1 to remove it again after, for an update that
//	isn't a cumulative one.
func TestHotfixInstallOnEC2(t *testing.T) {
	bin := os.Getenv("CONN3X_WIN_BIN")
	kb, url, sum := os.Getenv("CONN3X_HOTFIX_KB"), os.Getenv("CONN3X_HOTFIX_URL"), os.Getenv("CONN3X_HOTFIX_SHA256")
	if bin == "" || os.Getenv("CONN3X_WIN_REBOOT") == "" || kb == "" || url == "" || sum == "" {
		t.Skip("needs CONN3X_WIN_BIN, CONN3X_WIN_REBOOT and CONN3X_HOTFIX_KB, _URL and _SHA256")
	}
	c := connect(t)
	if s, err := windows.ReadHotfix(context.Background(), c, kb); err != nil || s.Installed {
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
	if s, err := windows.ReadHotfix(context.Background(), c, kb); err != nil || !s.Installed {
		t.Fatalf("%s after the install: %+v, %v", kb, s, err)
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
	if s, err := windows.ReadHotfix(context.Background(), c, kb); err != nil || s.Installed {
		t.Errorf("%s after the removal: %+v, %v", kb, s, err)
	}
	if out := tool(0, "plan", "-detailed-exitcode"); !strings.Contains(out, "No changes.") {
		t.Errorf("plan after the removal:\n%s", out)
	}
}
