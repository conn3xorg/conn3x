param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
$PSModuleAutoLoadingPreference = 'None'
Import-Module Storage
Import-Module CimCmdlets
# Only Get-Disk, Get-Partition and Get-Volume: the disk by unique ID or
# number, every partition on it with its volume, who holds the drive letter,
# and where the page files are. Go decides what's safe to change.
$disks = @(Get-Disk | Where-Object { if ($A.unique_id) { $_.UniqueId -eq $A.unique_id } else { $_.Number -eq $A.number } })
$out = @{ found = $disks.Count; partitions = @() }
if ($disks.Count -eq 1) {
  $d = $disks[0]
  $out.disk = @{ number = [long]$d.Number; unique_id = [string]$d.UniqueId; friendly_name = [string]$d.FriendlyName; partition_style = [string]$d.PartitionStyle
    is_offline = [bool]$d.IsOffline; is_read_only = [bool]$d.IsReadOnly; is_system = [bool]$d.IsSystem; is_boot = [bool]$d.IsBoot; is_clustered = [bool]$d.IsClustered
    partitions = [int]$d.NumberOfPartitions }
  $out.partitions = @(Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue | ForEach-Object {
    $v = Get-Volume -Partition $_ -ErrorAction SilentlyContinue | Select-Object -First 1
    @{ number = [long]$_.PartitionNumber; drive_letter = $(if ([string]$_.DriveLetter -match '^[A-Za-z]$') { [string]$_.DriveLetter } else { '' })
       access_paths = @($_.AccessPaths | ForEach-Object { [string]$_ }); gpt_type = [string]$_.GptType; guid = [string]$_.Guid
       file_system = $(if ($v) { [string]$v.FileSystem } else { '' }); label = $(if ($v) { [string]$v.FileSystemLabel } else { '' }) }
  })
}
# A letter can belong to a partition, or to a volume with none, such as a DVD drive.
$lp = Get-Partition -DriveLetter $A.letter -ErrorAction SilentlyContinue | Select-Object -First 1
$lv = Get-Volume -DriveLetter $A.letter -ErrorAction SilentlyContinue | Select-Object -First 1
$out.letter = @{ used = [bool]($lp -or $lv); disk = $(if ($lp) { [long]$lp.DiskNumber } else { -1 }); partition = $(if ($lp) { [long]$lp.PartitionNumber } else { -1 }) }
$out.page_files = @(Get-CimInstance Win32_PageFileUsage | ForEach-Object { [string]$_.Name })
$out
