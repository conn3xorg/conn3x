param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# The Uninstall keys, in the 64-bit and 32-bit views. Never Win32_Product, which
# can start a repair of every MSI on the host. The commands are only read here,
# as stored, with no %VAR% filled in: Go decides what of them may run.
foreach ($view in 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\') {
  $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($view + $A.code, $false)
  if ($k) {
    try { return @{ installed = $true; quiet = [string]$k.GetValue('QuietUninstallString', '', 'DoNotExpandEnvironmentNames'); uninstall = [string]$k.GetValue('UninstallString', '', 'DoNotExpandEnvironmentNames') } } finally { $k.Close() }
  }
}
@{ installed = $false }
