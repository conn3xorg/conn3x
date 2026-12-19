# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0

# Included by apply scripts that install what can ask for a reboot.
# Set-RebootPending records that one is needed: it never reboots.
function Set-RebootPending {
  # Volatile: the key goes with the next boot. windows_reboot's check finds it,
  # so a run that stops before its reboot step plans that reboot next time.
  # The parent first, as an ordinary key: made in the same call, it would be
  # volatile too, and take anything else Conn3x keeps there with it.
  $parent = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\Conn3x')
  try {
    $k = $parent.CreateSubKey('RebootRequired', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::Volatile)
    $k.Close()
  } finally { $parent.Close() }
}
