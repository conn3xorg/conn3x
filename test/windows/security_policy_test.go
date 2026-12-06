// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build windowshost

package windowshost

import (
	"context"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/modules/windows"
)

// MinimumPasswordLength and LockoutBadCount are set, the length is changed
// by hand with net accounts, seen as drift and set back. Both go back to
// what the runner had however the test ends.
func TestSecurityPolicyFlow(t *testing.T) {
	f := newFlow(t)
	c := connect(t)
	ctx := context.Background()
	read := func(key string) windows.ActualSecurityPolicy {
		t.Helper()
		a, err := windows.ReadSecurityPolicy(ctx, c, windows.SecurityPolicy{Section: "System Access", Key: key})
		if err != nil {
			t.Fatal(err)
		}
		if !a.Exists {
			t.Fatalf("the runner's policy has no %s", key)
		}
		return a
	}
	length, lockout := read("MinimumPasswordLength").Value, read("LockoutBadCount").Value
	t.Cleanup(func() {
		run(t, c, `param($A) net.exe accounts /minpwlen:$($A.l) /lockoutthreshold:$($A.b) | Out-Null; if ($LASTEXITCODE) { throw "net accounts exited with $LASTEXITCODE" }`,
			map[string]any{"l": length, "b": lockout})
	})
	// Start from values the steps change, whatever the runner had.
	run(t, c, `net.exe accounts /minpwlen:0 /lockoutthreshold:0 | Out-Null; if ($LASTEXITCODE) { throw "net accounts exited with $LASTEXITCODE" }`, nil)

	f.cycle(`step "min_password_length" {
    windows_security_policy {
      section = "System Access"
      key     = "MinimumPasswordLength"
      value   = "14"
    }
  }

  step "lockout" {
    windows_security_policy {
      section = "System Access"
      key     = "LockoutBadCount"
      value   = "5"
    }
  }`, func() {
		run(t, c, `net.exe accounts /minpwlen:8 | Out-Null; if ($LASTEXITCODE) { throw "net accounts exited with $LASTEXITCODE" }`, nil)
	})
	if l, b := read("MinimumPasswordLength").Value, read("LockoutBadCount").Value; l != "14" || b != "5" {
		t.Errorf("after the last apply: MinimumPasswordLength %s, LockoutBadCount %s", l, b)
	}
}
