param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
$PSModuleAutoLoadingPreference = 'None'
Import-Module Storage
# Go planned each change from a read. The disk goes by its unique ID, and
# the checks that keep data safe are made again right before each change,
# so a disk that changed since the read is refused, not formatted.
$disk = @(Get-Disk | Where-Object { $_.UniqueId -eq $A.unique_id })
if ($disk.Count -ne 1) { throw "$($disk.Count) disks have unique ID $($A.unique_id), not one" }
$n = $disk[0].Number
if ($disk[0].IsSystem -or $disk[0].IsBoot) { throw "disk $n is the system or boot disk" }
if ($A.online -and (Get-Disk -Number $n).IsOffline) { Set-Disk -Number $n -IsOffline $false }
# Windows can bring a new disk online read-only.
if ($A.writable -or (($A.initialize -or $A.create) -and (Get-Disk -Number $n).IsReadOnly)) { Set-Disk -Number $n -IsReadOnly $false }
if ($A.initialize) {
  if ([string](Get-Disk -Number $n).PartitionStyle -ne 'RAW') { throw "disk $n is no longer RAW, so Conn3x won't initialize it" }
  Initialize-Disk -Number $n -PartitionStyle GPT
}
if ($A.create) {
  $msr = '{e3c9e316-0b5c-4db8-817d-f92df00215ae}'
  $held = @(Get-Partition -DiskNumber $n -ErrorAction SilentlyContinue | Where-Object { $_.GptType -ne $msr })
  if ($held.Count -or [string](Get-Disk -Number $n).PartitionStyle -ne 'GPT') { throw "disk $n now holds a partition or isn't GPT, so Conn3x won't make one" }
  $p = New-Partition -DiskNumber $n -UseMaximumSize -DriveLetter $A.letter
  try {
    $f = @{ Partition = $p; FileSystem = $A.file_system; Confirm = $false }
    if ($null -ne $A.label) { $f.NewFileSystemLabel = $A.label }
    if ($A.allocation_unit_size) { $f.AllocationUnitSize = [uint32]$A.allocation_unit_size }
    $null = Format-Volume @f
  } catch {
    # The partition is the empty one made above. Left without a file system,
    # every later run would refuse it, so take it away again.
    Remove-Partition -DiskNumber $n -PartitionNumber $p.PartitionNumber -Confirm:$false -ErrorAction SilentlyContinue
    throw
  }
}
if ($A.set_letter) { Set-Partition -DiskNumber $n -PartitionNumber $A.partition -NewDriveLetter $A.letter }
if ($A.set_label) { Set-Volume -DriveLetter $A.letter -NewFileSystemLabel $A.label }
