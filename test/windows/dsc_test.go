// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build windowshost

package windowshost

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
)

// The built-in resources' key properties, as their CIM classes declare them.
func TestDSCResolveBuiltins(t *testing.T) {
	c := connect(t)
	for resource, keys := range map[string][]string{"Environment": {"Name"}, "Registry": {"Key", "ValueName"}} {
		r, err := windows.ResolveDSC(context.Background(), c, windows.DSC{Resource: resource, Module: "PSDesiredStateConfiguration"})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range r.Properties {
			if p.Key {
				got = append(got, p.Name)
			}
		}
		// CIM spells Registry's Key as "key", as Ansible's win_dsc notes.
		slices.SortFunc(got, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
		if !strings.EqualFold(strings.Join(got, ","), strings.Join(keys, ",")) || !r.HasEnsure() {
			t.Errorf("%s: keys %v, want %v; properties %+v", resource, got, keys, r.Properties)
		}
	}
}

// A machine variable set through the Environment resource, with $(...),
// quotes and a backtick that must arrive as written: the next plan is clean,
// a change by hand is drift and is set back, and removing the step with
// on_remove = "absent" deletes it. The variable goes however the test ends.
func TestDSCEnvironmentFlow(t *testing.T) {
	f := newFlow(t)
	c := connect(t)
	name := "CONN3X_DSC_" + strings.ToUpper(suffix())
	const value = "dsc $(Get-Date) 'q' \"dq\" back`tick"
	read := func() string {
		t.Helper()
		return strings.TrimRight(run(t, c, `param($A) $v = [Environment]::GetEnvironmentVariable($A.n, 'Machine'); if ($null -eq $v) { '<none>' } else { $v }`, map[string]any{"n": name}).Text, "\r\n")
	}
	t.Cleanup(func() {
		run(t, c, `param($A) [Environment]::SetEnvironmentVariable($A.n, $null, 'Machine')`, map[string]any{"n": name})
	})
	steps := fmt.Sprintf(`step "env" {
    windows_dsc {
      resource_name = "Environment"
      module_name   = "PSDesiredStateConfiguration"
      properties = {
        Name   = %q
        Value  = %q
        Ensure = "Present"
      }
      on_remove = "absent"
    }
  }`, name, value)
	f.cycle(steps, func() {
		run(t, c, `param($A) [Environment]::SetEnvironmentVariable($A.n, 'changed by hand', 'Machine')`, map[string]any{"n": name})
	})
	if got := read(); got != value {
		t.Fatalf("after the last apply: %q, want %q", got, value)
	}

	// A property Environment doesn't declare is refused, naming the ones it does.
	f.write(strings.Replace(steps, `Ensure = "Present"`, `Ensure = "Present"
        Colour = "red"`, 1))
	if out := f.expect(1, "apply", "-auto-approve"); !strings.Contains(out, "Environment has no property Colour") {
		t.Errorf("an unknown property:\n%s", out)
	}

	f.write(``)
	f.expect(0, "apply", "-auto-approve")
	if got := read(); got != "<none>" {
		t.Errorf("after removing the step with on_remove = \"absent\": %q", got)
	}
}

// A DWORD under a key the test makes and deletes, set through the Registry
// resource: clean plan, drift by hand, set back, removed with "absent".
func TestDSCRegistryFlow(t *testing.T) {
	f := newFlow(t)
	c := connect(t)
	key := `SOFTWARE\Conn3xDscTest-` + suffix()
	run(t, c, `param($A) [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($A.k).Close()`, map[string]any{"k": key})
	t.Cleanup(func() {
		run(t, c, `param($A) [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree($A.k, $false)`, map[string]any{"k": key})
	})
	level := func() string {
		t.Helper()
		return strings.TrimSpace(run(t, c, `param($A) $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($A.k, $false); try { $v = $k.GetValue('Level'); if ($null -eq $v) { '<none>' } else { "$($k.GetValueKind('Level')) $v" } } finally { $k.Close() }`, map[string]any{"k": key}).Text)
	}
	f.cycle(fmt.Sprintf(`step "level" {
    windows_dsc {
      resource_name = "Registry"
      module_name   = "PSDesiredStateConfiguration"
      properties = {
        Key       = %q
        ValueName = "Level"
        ValueType = "Dword"
        ValueData = ["3"]
        Ensure    = "Present"
      }
      on_remove = "absent"
    }
  }`, `HKEY_LOCAL_MACHINE\`+key), func() {
		run(t, c, `param($A) Set-ItemProperty -LiteralPath ('HKLM:\' + $A.k) -Name Level -Value 5 -Type DWord`, map[string]any{"k": key})
	})
	if got := level(); got != "DWord 3" {
		t.Fatalf("after the last apply: %q", got)
	}
	f.write(``)
	f.expect(0, "apply", "-auto-approve")
	if got := level(); got != "<none>" {
		t.Errorf("after removing the step with on_remove = \"absent\": %q", got)
	}
}
