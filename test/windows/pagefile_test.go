// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build windowshost

package windowshost

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
	"github.com/opentofu/opentofu/internal/conn3x/modules/windows/ps"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// pfState is a PowerShell function, PF, that prints the page file settings
// as CIM lists them and as the PagingFiles registry value holds them.
const pfState = `function PF {
  $c = (Get-CimInstance Win32_PageFileSetting | ForEach-Object { "$($_.Name) $($_.InitialSize)/$($_.MaximumSize)" }) -join ', '
  $r = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management').PagingFiles -join ', '
  "CIM [$c] PagingFiles [$r]"
}
`

// cimRestoreLogged puts the settings back through CIM, as the step writes
// them, logging both stores after every operation. It only diagnoses: the
// registry restore after it is what cleanup relies on. Each setting
// arrives as one "name|initial|maximum" string.
const cimRestoreLogged = `param($A)
` + pfState + `$log = @("start: $(PF)")
$want = @{}
foreach ($line in @($A.settings)) {
  $name, $initial, $maximum = ([string]$line).Split('|')
  if ($name -notmatch '^[A-Za-z]:\\') { throw "not a page file path: '$name'" }
  $want[$name.ToLowerInvariant()] = @{ name = $name; initial = [uint32]$initial; maximum = [uint32]$maximum }
}
foreach ($p in @(Get-CimInstance Win32_PageFileSetting | Where-Object { -not $want.ContainsKey(([string]$_.Name).ToLowerInvariant()) })) {
  Remove-CimInstance -InputObject $p
  $log += "Remove-CimInstance $($p.Name): $(PF)"
}
foreach ($s in $want.Values) {
  $p = Get-CimInstance Win32_PageFileSetting | Where-Object { $_.Name -eq $s.name } | Select-Object -First 1
  $log += "Get $($s.name) found=$([bool]$p): $(PF)"
  if (-not $p) {
    $p = New-CimInstance -ClassName Win32_PageFileSetting -Property @{ Name = $s.name }
    $log += "New-CimInstance $($s.name) returned $($p.Name): $(PF)"
  }
  Set-CimInstance -InputObject $p -Property @{ InitialSize = $s.initial; MaximumSize = $s.maximum }
  $log += "Set-CimInstance $($p.Name) $($s.initial)/$($s.maximum): $(PF)"
}
$cs = Get-CimInstance Win32_ComputerSystem
if ([bool]$cs.AutomaticManagedPagefile -ne [bool]$A.automatic) {
  Set-CimInstance -InputObject $cs -Property @{ AutomaticManagedPagefile = [bool]$A.automatic }
  $log += "AutomaticManagedPagefile=$([bool]$A.automatic): $(PF)"
}
$log -join "` + "`" + `n"`

// regRestore writes back what the runner started with: automatic
// management through CIM, then the PagingFiles value, the store Windows
// reads at boot, straight with Set-ItemProperty.
const regRestore = `param($A)
$cs = Get-CimInstance Win32_ComputerSystem
if ([bool]$cs.AutomaticManagedPagefile -ne [bool]$A.automatic) { Set-CimInstance -InputObject $cs -Property @{ AutomaticManagedPagefile = [bool]$A.automatic } }
Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -Name PagingFiles -Value ([string[]]@($A.lines)) -Type MultiString`

const readPagingFiles = `(Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management').PagingFiles -join "` + "`" + `n"`

// C: gets a fixed-size page file, which is resized by hand, seen as drift
// and set back. A drive that isn't there is refused. The runner's own
// settings are put back however the test ends, and nothing restarts it.
func TestPagefileFlow(t *testing.T) {
	f := newFlow(t)
	c := connect(t)
	ctx := context.Background()
	orig, err := windows.ReadPagefile(ctx, c, "C")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the runner's page file settings: %+v", orig)
	origReg := pagingFiles(t, c)
	t.Logf("the runner's PagingFiles: %q", origReg)
	state := func(when string) {
		t.Logf("%s %s: %s", time.Now().Format(time.TimeOnly), when, strings.TrimSpace(run(t, c, pfState+"PF", nil).Text))
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		settings := []string{}
		for _, s := range orig.Settings {
			settings = append(settings, fmt.Sprintf("%s|%d|%d", s.Name, s.InitialSize, s.MaximumSize))
		}
		res, err := ps.User(ctx, c, cimRestoreLogged, map[string]any{"automatic": orig.AutomaticManaged, "settings": settings}, 2*time.Minute)
		t.Logf("CIM restore, after each operation (diagnostic; err %v):\n%s", err, strings.TrimSpace(res.Text))
		if _, err := ps.User(ctx, c, regRestore, map[string]any{"automatic": orig.AutomaticManaged, "lines": origReg}, 2*time.Minute); err != nil {
			t.Errorf("writing PagingFiles back: %v", err)
			return
		}
		state("after the registry restore")
		if got := pagingFiles(t, c); !reflect.DeepEqual(got, origReg) {
			t.Errorf("PagingFiles after the restore: %q, want %q", got, origReg)
		}
		now, err := windows.ReadPagefile(ctx, c, "C")
		if err != nil || now.AutomaticManaged != orig.AutomaticManaged || !sameSettings(now.Settings, orig.Settings) {
			t.Errorf("page file settings after putting them back: %+v %v, want %+v", now, err, orig)
		}
	})
	// Sizes the runner doesn't have already, so the first plan has a change.
	initial, maximum := int64(2048), int64(4096)
	for _, s := range orig.Settings {
		if strings.EqualFold(s.Name, `C:\pagefile.sys`) && s.InitialSize == initial && s.MaximumSize == maximum {
			initial = 3072
		}
	}

	t.Logf("%s: setting C: to %d-%d MB", time.Now().Format(time.TimeOnly), initial, maximum)
	f.write(fmt.Sprintf(`step "pagefile" {
    windows_pagefile {
      drive        = "C"
      initial_size = %d
      maximum_size = %d
    }
  }`, initial, maximum))
	f.expect(0, "init")
	f.expect(2, "plan", "-detailed-exitcode")
	f.expect(0, "apply", "-auto-approve")
	f.expect(0, "plan", "-detailed-exitcode")
	if got := restartNeeded(t, f); got != "true" {
		t.Errorf("restart_needed after the change: %s", got)
	}
	a, err := windows.ReadPagefile(ctx, c, "C")
	if err != nil {
		t.Fatal(err)
	}
	state("after the first apply")
	if a.AutomaticManaged || !sameSettings(onC(a.Settings), []windows.PagefileSetting{{Name: `C:\pagefile.sys`, InitialSize: initial, MaximumSize: maximum}}) {
		t.Errorf("after apply: %+v", a)
	}
	// Without remove_others, every other drive's setting is left as it was.
	if !sameSettings(offC(a.Settings), offC(orig.Settings)) {
		t.Errorf("the step changed other drives' page files: %+v, were %+v", offC(a.Settings), offC(orig.Settings))
	}

	t.Logf("%s: resizing by hand", time.Now().Format(time.TimeOnly))
	// Resized by hand through CIM.
	run(t, c, `Get-CimInstance Win32_PageFileSetting | Where-Object { $_.Name -like 'C:*' } | ForEach-Object { Set-CimInstance -InputObject $_ -Property @{ InitialSize = [uint32]1024; MaximumSize = [uint32]1024 } }`, nil)
	f.expect(2, "drift")
	f.expect(0, "apply", "-auto-approve")
	f.expect(0, "plan", "-detailed-exitcode")
	if a, err := windows.ReadPagefile(ctx, c, "C"); err != nil || a.AutomaticManaged || !sameSettings(onC(a.Settings), []windows.PagefileSetting{{Name: `C:\pagefile.sys`, InitialSize: initial, MaximumSize: maximum}}) {
		t.Errorf("after setting it back: %+v %v", a, err)
	}

	// remove_others on the step for C: deletes every other drive's setting
	// and keeps C:'s. Logged before and after, to see what Remove-CimInstance
	// does on a real host.
	state("before remove_others")
	f.write(fmt.Sprintf(`step "pagefile" {
    windows_pagefile {
      drive         = "C"
      initial_size  = %d
      maximum_size  = %d
      remove_others = true
    }
  }`, initial, maximum))
	f.expect(0, "apply", "-auto-approve")
	state("after remove_others")
	if a, err := windows.ReadPagefile(ctx, c, "C"); err != nil {
		t.Fatal(err)
	} else if len(onC(a.Settings)) == 0 {
		t.Errorf("remove_others deleted C:'s own page file setting: %+v", a.Settings)
	} else if !sameSettings(a.Settings, []windows.PagefileSetting{{Name: `C:\pagefile.sys`, InitialSize: initial, MaximumSize: maximum}}) {
		t.Errorf("after remove_others: %+v, want only C:", a.Settings)
	}

	// A drive the runner doesn't have is refused, and nothing changes.
	used := run(t, c, `(Get-CimInstance Win32_LogicalDisk | ForEach-Object { $_.DeviceID }) -join ' '`, nil).Text
	missing := ""
	for l := 'Z'; l >= 'D' && missing == ""; l-- {
		if !strings.Contains(strings.ToUpper(used), string(l)+":") {
			missing = string(l)
		}
	}
	if missing == "" {
		t.Fatal("every letter from D to Z is in use")
	}
	before, err := windows.ReadPagefile(ctx, c, "C")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: refusing missing drive %s:", time.Now().Format(time.TimeOnly), missing)
	g := newFlow(t)
	g.write(fmt.Sprintf(`step "pagefile" {
    windows_pagefile {
      drive          = %q
      system_managed = true
      remove_others  = true
    }
  }`, missing))
	g.expect(0, "init")
	if out := g.expect(1, "apply", "-auto-approve"); !strings.Contains(out, "doesn't exist on this host") {
		t.Errorf("apply on %s: didn't say why:\n%s", missing, out)
	}
	if after, err := windows.ReadPagefile(ctx, c, "C"); err != nil || after.AutomaticManaged != before.AutomaticManaged || !sameSettings(after.Settings, before.Settings) {
		t.Errorf("a refused step changed the settings: %+v %v, was %+v", after, err, before)
	}
}

func pagingFiles(t *testing.T, c *ssh.Client) []string {
	t.Helper()
	out := strings.TrimSpace(run(t, c, readPagingFiles, nil).Text)
	if out == "" {
		return []string{}
	}
	return strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
}

func onC(s []windows.PagefileSetting) []windows.PagefileSetting {
	var out []windows.PagefileSetting
	for _, x := range s {
		if strings.HasPrefix(strings.ToUpper(x.Name), "C:") {
			out = append(out, x)
		}
	}
	return out
}

func offC(s []windows.PagefileSetting) []windows.PagefileSetting {
	var out []windows.PagefileSetting
	for _, x := range s {
		if !strings.HasPrefix(strings.ToUpper(x.Name), "C:") {
			out = append(out, x)
		}
	}
	return out
}

func sameSettings(a, b []windows.PagefileSetting) bool {
	fold := func(s []windows.PagefileSetting) map[string][2]int64 {
		m := map[string][2]int64{}
		for _, x := range s {
			m[strings.ToLower(x.Name)] = [2]int64{x.InitialSize, x.MaximumSize}
		}
		return m
	}
	return reflect.DeepEqual(fold(a), fold(b))
}

// restartNeeded is the windows_pagefile step's restart_needed in state, the
// only step the circuit has.
func restartNeeded(t *testing.T, f *flow) string {
	t.Helper()
	out, code := f.tool("show", "-json", "-no-color")
	switch {
	case code != 0:
		t.Fatalf("show: exit %d\n%s", code, out)
	case strings.Contains(out, `"restart_needed":true`):
		return "true"
	case strings.Contains(out, `"restart_needed":false`):
		return "false"
	}
	t.Fatalf("no restart_needed in state:\n%s", out)
	return ""
}
