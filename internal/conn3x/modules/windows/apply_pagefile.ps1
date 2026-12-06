param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
$PSModuleAutoLoadingPreference = 'None'
Import-Module CimCmdlets
# Go planned each change from a read. Nothing here restarts the host: the
# new settings take effect at the next restart.
if ($A.drive) {
  # Checked again right before the change: only a fixed disk gets a page file.
  if ($A.drive -notmatch '^[A-Z]$') { throw "drive $($A.drive) isn't a letter" }
  $d = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($A.drive):'" | Select-Object -First 1
  if (-not $d -or [long]$d.DriveType -ne 3) { throw "drive $($A.drive): isn't a fixed disk on this host" }
}
if ($null -ne $A.automatic) {
  Set-CimInstance -InputObject (Get-CimInstance Win32_ComputerSystem) -Property @{ AutomaticManagedPagefile = [bool]$A.automatic }
}
$sizes = @{ InitialSize = [uint32]$A.initial; MaximumSize = [uint32]$A.maximum }
if ($A.create) {
  # As community.windows' win_pagefile does: create it by name, then set
  # the sizes on the new instance. 0 and 0 is a system-managed size.
  $p = New-CimInstance -ClassName Win32_PageFileSetting -Property @{ Name = "$($A.drive):\pagefile.sys" }
  Set-CimInstance -InputObject $p -Property $sizes
}
if ($A.resize) {
  Get-CimInstance Win32_PageFileSetting | Where-Object { $_.Name -eq $A.resize } | ForEach-Object { Set-CimInstance -InputObject $_ -Property $sizes }
}
# remove_others: the page file settings on other drives, by name. Last, so
# a failure before it never leaves the host with no page file configured.
foreach ($name in @($A.remove)) {
  Get-CimInstance Win32_PageFileSetting | Where-Object { $_.Name -eq $name } | ForEach-Object { Remove-CimInstance -InputObject $_ }
}
