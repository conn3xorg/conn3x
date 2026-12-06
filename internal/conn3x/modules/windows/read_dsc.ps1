param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Runs the DSC resource's Test, which decides whether the step is in sync,
# and its Get, only to show the host's values. The properties arrive as JSON
# data, already checked in Go against the types the resource declares; -as
# makes each the .NET type of its CIM type. Nothing in a value is ever run.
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
$mod = if ($A.module) { @{ ModuleName = $A.module; ModuleVersion = $A.module_version } } else { 'PSDesiredStateConfiguration' }
$test = Invoke-DscResource -Name $A.resource -ModuleName $mod -Method Test -Property $p
$out = @{ in_sync = [bool]$test.InDesiredState; got = $false; current = @{} }
# Get is only for showing: a resource whose Get fails is still in sync or not.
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
