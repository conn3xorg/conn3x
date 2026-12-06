param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
$PSModuleAutoLoadingPreference = 'None'
Import-Module CimCmdlets
# Only Get-CimInstance: whether Windows manages page files itself, every
# page file setting, and what kind of drive the step's drive is. Go decides
# what to change.
$out = @{ automatic = [bool](Get-CimInstance Win32_ComputerSystem).AutomaticManagedPagefile; drive_type = -1
  settings = @(Get-CimInstance Win32_PageFileSetting | ForEach-Object { @{ name = [string]$_.Name; initial = [long]$_.InitialSize; maximum = [long]$_.MaximumSize } }) }
if ($A.drive -match '^[A-Z]$') {
  # Go checked drive is one letter. Filtered by WMI, so no other drive,
  # such as an empty DVD drive, is asked about.
  $d = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($A.drive):'" | Select-Object -First 1
  if ($d) { $out.drive_type = [long]$d.DriveType }
}
$out
