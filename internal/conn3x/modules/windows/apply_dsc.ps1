param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Runs the DSC resource's Test, then Set when Test says the host differs, as
# Ansible's win_dsc does, then Test again. The properties are built as in
# read_dsc.ps1, from JSON data that is never run. Each credential becomes a
# SecureString through .NET, never through a cmdlet, as in apply_ad_user.ps1:
# a logging policy can record a cmdlet's parameters.
$types = @{ Boolean = [bool]; String = [string]; Char16 = [char]; DateTime = [datetime]; Real32 = [single]; Real64 = [double]; SInt8 = [sbyte]; UInt8 = [byte]; SInt16 = [int16]; UInt16 = [uint16]; SInt32 = [int32]; UInt32 = [uint32]; SInt64 = [int64]; UInt64 = [uint64] }
$arrays = @{ Boolean = [bool[]]; String = [string[]]; Char16 = [char[]]; DateTime = [datetime[]]; Real32 = [single[]]; Real64 = [double[]]; SInt8 = [sbyte[]]; UInt8 = [byte[]]; SInt16 = [int16[]]; UInt16 = [uint16[]]; SInt32 = [int32[]]; UInt32 = [uint32[]]; SInt64 = [int64[]]; UInt64 = [uint64[]] }
$p = @{}
foreach ($x in $A.properties) {
  $t = $types[$x.type]
  if (-not $t) { throw "$($x.name) is a $($x.type), which windows_dsc can't set" }
  $v = @(foreach ($e in $x.list) {
      $c = $e -as $t
      if ($null -eq $c) { throw "$($x.name): the value isn't a $($x.type)" }
      $c
    })
  # Assigned in each branch: an if used as a value would unroll a one-item array.
  if ($x.array) { $p[$x.name] = $v -as $arrays[$x.type] } else { $p[$x.name] = $v[0] }
}
foreach ($c in $A.credentials) {
  $p[$c.name] = [Management.Automation.PSCredential]::new([string]$c.user, [Net.NetworkCredential]::new('', [string]$c.password).SecurePassword)
}
$mod = if ($A.module) { @{ ModuleName = $A.module; ModuleVersion = $A.module_version } } else { 'PSDesiredStateConfiguration' }
$out = @{ in_sync = $true; changed = $false; reboot = $false; got = $false; current = @{} }
if (-not (Invoke-DscResource -Name $A.resource -ModuleName $mod -Method Test -Property $p).InDesiredState) {
  $set = Invoke-DscResource -Name $A.resource -ModuleName $mod -Method Set -Property $p
  $out.changed = $true
  $out.reboot = [bool]$set.RebootRequired
  $out.in_sync = [bool](Invoke-DscResource -Name $A.resource -ModuleName $mod -Method Test -Property $p).InDesiredState
}
$got = $null
try { $got = Invoke-DscResource -Name $A.resource -ModuleName $mod -Method Get -Property $p } catch { $got = $null }
if ($got) {
  $out.got = $true
  foreach ($x in $A.properties) {
    $val = $got.($x.name)
    $out.current[$x.name] = $null
    if ($null -ne $val) { $out.current[$x.name] = @($val | ForEach-Object { if ($_ -is [datetime]) { $_.ToString('o') } else { [string]$_ } }) }
  }
}
$out
