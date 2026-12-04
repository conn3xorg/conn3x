// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build windowshost

package windowshost

import (
	"fmt"
	"strings"
	"testing"
)

// The steps import took on in #1782, made by Conn3x, forgotten by state,
// then adopted with import = true, after which the plan is clean. The
// hostname, time zone and Public firewall profile are the runner's own, so
// nothing about them changes; SeBackupPrivilege for Administrators is a
// Windows default. TelnetClient is put back as it was.
func TestImportAdoptsMore(t *testing.T) {
	f := newFlow(t)
	c := connect(t)
	sfx := suffix()
	dir := `C:\conn3x-imp-` + sfx

	host := strings.TrimSpace(run(t, c, `(Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName').ComputerName`, nil).Text)
	zone := strings.TrimSpace(run(t, c, `(Get-TimeZone).Id`, nil).Text)
	profile := strings.Split(strings.TrimSpace(run(t, c, `$p = Get-NetFirewallProfile -Name Public; "$($p.Enabled)|$($p.DefaultInboundAction)|$($p.DefaultOutboundAction)"`, nil).Text), "|")
	if len(profile) != 3 {
		t.Fatalf("Public profile: %v", profile)
	}
	// NotConfigured reads as Windows' default: inbound blocked, outbound allowed.
	action := func(a, def string) string {
		if a == "Allow" || a == "Block" {
			return strings.ToLower(a)
		}
		return def
	}

	// A .cer of a certificate that isn't in any store yet.
	run(t, c, `param($A)
$null = [IO.Directory]::CreateDirectory($A.d)
$cert = New-SelfSignedCertificate -Subject 'CN=conn3x-import' -CertStoreLocation Cert:\LocalMachine\My
$null = Export-Certificate -Cert $cert -FilePath "$($A.d)\ca.cer"
Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($cert.Thumbprint)"`, map[string]any{"d": dir})
	// A DNS zone, as TestDNSRecord makes one.
	dnsZone := "conn3x-imp-" + sfx + ".test"
	run(t, c, `param($A)
if (-not (Get-WindowsFeature DNS).Installed) { $null = Install-WindowsFeature DNS -IncludeManagementTools -ErrorAction Stop }
Add-DnsServerPrimaryZone -Name $A.z -ZoneFile "$($A.z).dns" -ErrorAction Stop`, map[string]any{"z": dnsZone})
	pkg := "C3xImp" + sfx
	feed := chocoFeed(t, pkg)
	t.Cleanup(func() {
		run(t, c, `param($A)
Remove-DnsServerZone -Name $A.z -Force -ErrorAction SilentlyContinue
Get-ChildItem Cert:\LocalMachine\TrustedPeople | Where-Object Subject -eq 'CN=conn3x-import' | Remove-Item
Remove-Item -LiteralPath $A.d -Recurse -Force -ErrorAction SilentlyContinue`, map[string]any{"z": dnsZone, "d": dir})
	})
	telnet := strings.TrimSpace(run(t, c, `[string](Get-WindowsOptionalFeature -Online -FeatureName TelnetClient).State`, nil).Text)
	if telnet != "" {
		t.Cleanup(func() {
			if telnet != "Enabled" {
				run(t, c, `Disable-WindowsOptionalFeature -Online -FeatureName TelnetClient -NoRestart | Out-Null`, nil)
			}
		})
	}

	q := func(s string) string { return fmt.Sprintf("%q", s) }
	steps := func(imp bool) string {
		s := fmt.Sprintf(`step "dir" {
    windows_directory {
      path = %[2]s
    }
  }
  step "env" {
    import = %[1]t
    windows_environment {
      name      = "C3X_IMPORT_%[3]s"
      value     = %[2]s
      on_remove = "delete"
    }
  }
  step "path" {
    import = %[1]t
    windows_path {
      element   = %[2]s
      on_remove = "delete"
    }
  }
  step "share" {
    import = %[1]t
    windows_share {
      name = "C3xImport%[3]s"
      path = %[2]s
    }
  }
  step "cert" {
    import = %[1]t
    windows_certificate {
      path       = %[4]s
      store_name = "TrustedPeople"
      on_remove  = "delete"
    }
  }
  step "dns" {
    import = %[1]t
    windows_dns_record {
      zone   = %[5]q
      name   = "www"
      type   = "A"
      values = ["192.0.2.10"]
    }
  }
  step "pkg" {
    import = %[1]t
    windows_choco_package {
      name    = %[6]q
      version = "1.0.0"
      source  = %[7]s
    }
  }
  step "host" {
    import = %[1]t
    windows_hostname {
      name = %[8]q
    }
  }
  step "zone" {
    import = %[1]t
    windows_timezone {
      name = %[9]q
    }
  }
  step "public" {
    import = %[1]t
    windows_firewall_profile {
      name             = "public"
      enabled          = %[10]t
      default_inbound  = %[11]q
      default_outbound = %[12]q
    }
  }
  step "right" {
    import = %[1]t
    windows_user_right {
      name       = "SeBackupPrivilege"
      principals = ["S-1-5-32-544"]
    }
  }`, imp, q(dir), sfx, q(dir+`\ca.cer`), dnsZone, strings.ToLower(pkg), q(feed), host, zone,
			profile[0] != "False", action(profile[1], "block"), action(profile[2], "allow"))
		if telnet != "" {
			s += fmt.Sprintf(`
  step "telnet" {
    import = %t
    windows_optional_feature {
      name = "TelnetClient"
    }
  }`, imp)
		}
		return s
	}
	types := []string{
		"conn3x_windows_environment.win__env", "conn3x_windows_path.win__path", "conn3x_windows_share.win__share",
		"conn3x_windows_certificate.win__cert", "conn3x_windows_dns_record.win__dns", "conn3x_windows_choco_package.win__pkg",
		"conn3x_windows_hostname.win__host", "conn3x_windows_timezone.win__zone", "conn3x_windows_firewall_profile.win__public",
		"conn3x_windows_user_right.win__right",
	}
	if telnet != "" {
		types = append(types, "conn3x_windows_optional_feature.win__telnet")
	} else {
		t.Log("no TelnetClient feature on this runner: the optional feature isn't imported")
	}

	f.write(steps(false))
	f.expect(0, "init")
	t.Cleanup(func() { f.tool("destroy", "-auto-approve", "-no-color", "-input=false") })
	f.expect(0, "apply", "-auto-approve")
	if out, code := f.tool(append([]string{"state", "rm"}, types...)...); code != 0 {
		t.Fatalf("state rm: exit %d\n%s", code, out)
	}

	f.write(steps(true))
	out := f.expect(2, "plan", "-detailed-exitcode")
	if want := fmt.Sprintf("%d to import, 0 to add, 0 to change, 0 to destroy", len(types)); !strings.Contains(out, want) {
		t.Fatalf("plan after state rm: want %q\n%s", want, out)
	}
	f.expect(0, "apply", "-auto-approve")
	f.expect(0, "plan", "-detailed-exitcode")
}

// A .pfx step refuses import, so its password never has to reach state,
// and the error says to leave import off.
func TestImportRefusesPfx(t *testing.T) {
	f := newFlow(t)
	f.write(`step "cert" {
    import = true
    windows_certificate {
      path        = "C:\\conn3x-no-such\\web.pfx"
      store_name  = "My"
      password_wo = "unused"
    }
  }`)
	f.expect(0, "init")
	out := f.expect(1, "plan")
	if !strings.Contains(out, "can't import") || !strings.Contains(out, "password_wo") || strings.Contains(out, "unused") {
		t.Errorf("plan:\n%s", out)
	}
}
