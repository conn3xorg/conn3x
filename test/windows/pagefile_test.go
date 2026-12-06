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
)

// restorePagefiles puts back the page file settings and automatic
// management a test found: it deletes every setting that wasn't there,
// recreates each original by name with its sizes (0/0 is system managed),
// then sets automatic management back. Each setting arrives as one
// "name|initial|maximum" string: plain strings are how the other scripts
// take lists. A name that isn't a drive's path is refused, never created.
const restorePagefiles = `param($A)
$want = @{}
foreach ($line in @($A.settings)) {
  $name, $initial, $maximum = ([string]$line).Split('|')
  if ($name -notmatch '^[A-Za-z]:\\') { throw "not a page file path: '$name'" }
  $want[$name.ToLowerInvariant()] = @{ name = $name; initial = [uint32]$initial; maximum = [uint32]$maximum }
}
Get-CimInstance Win32_PageFileSetting | Where-Object { -not $want.ContainsKey(([string]$_.Name).ToLowerInvariant()) } | ForEach-Object { Remove-CimInstance -InputObject $_ }
foreach ($s in $want.Values) {
  $p = Get-CimInstance Win32_PageFileSetting | Where-Object { $_.Name -eq $s.name } | Select-Object -First 1
  if (-not $p) { $p = New-CimInstance -ClassName Win32_PageFileSetting -Property @{ Name = $s.name } }
  Set-CimInstance -InputObject $p -Property @{ InitialSize = $s.initial; MaximumSize = $s.maximum }
}
Set-CimInstance -InputObject (Get-CimInstance Win32_ComputerSystem) -Property @{ AutomaticManagedPagefile = [bool]$A.automatic }
# What it left, for the log.
(Get-CimInstance Win32_PageFileSetting | ForEach-Object { "$($_.Name) $($_.InitialSize)/$($_.MaximumSize)" }) -join '; '`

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
	t.Cleanup(func() {
		t.Logf("%s: putting the settings back", time.Now().Format(time.TimeOnly))
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		settings := []string{}
		for _, s := range orig.Settings {
			settings = append(settings, fmt.Sprintf("%s|%d|%d", s.Name, s.InitialSize, s.MaximumSize))
		}
		res, err := ps.User(ctx, c, restorePagefiles, map[string]any{"automatic": orig.AutomaticManaged, "settings": settings}, 2*time.Minute)
		if err != nil {
			t.Errorf("putting the page file settings back: %v", err)
			return
		}
		t.Logf("after the restore script: %s", strings.TrimSpace(res.Text))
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
	t.Logf("after apply: %+v", a)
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
