param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Finds the DSC resource and lists the properties its CIM class declares, the
# way Ansible's win_dsc does (plugins/modules/win_dsc.ps1 in
# ansible.windows). Nothing is installed: a module or version the host
# doesn't have comes back as such, for Go to refuse.
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'windows_dsc needs Windows PowerShell 5.1, not PowerShell 7' }
# The DSC engine is reached through WinRM's HTTP listener, which Ansible
# checks for first.
$port = ''
$ok = $false
try {
  $port = [string](Get-Item -LiteralPath 'WSMan:\localhost\Client\DefaultPorts\HTTP').Value
  $ok = [bool](Test-WSMan -Port $port -ErrorAction SilentlyContinue)
} catch { $ok = $false }
if (-not $ok) { return @{ wsman = $false; port = $port } }
# A binary resource has no Module; Invoke-DscResource finds it in
# PSDesiredStateConfiguration. The newest version unless one is named.
$all = @(Get-DscResource -Name $A.resource -ErrorAction SilentlyContinue |
    Where-Object { ($_.Module -and $_.Module.Name -eq $A.module) -or (-not $_.Module -and $A.module -eq 'PSDesiredStateConfiguration') } |
    Sort-Object -Property Version)
$res = if ($A.version) { $all | Where-Object { $_.Version -eq $A.version } | Select-Object -First 1 } else { $all | Select-Object -Last 1 }
$out = @{ wsman = $true; versions = @($all | ForEach-Object { [string]$_.Version }) }
if (-not $res) { return $out }
if ($res.ImplementedAs -eq 'Composite') { $out.composite = $true; return $out }
$mod = if ($res.Module) { @{ ModuleName = $res.Module.Name; ModuleVersion = [string]$res.Module.Version } } else { 'PSDesiredStateConfiguration' }
# As Ansible does, a Get with a property no resource has makes the DSC engine
# register this version's CIM class; the error it gives is expected.
try { $null = Invoke-DscResource -Name $res.Name -ModuleName $mod -Method Get -Property @{ Fake = 'Fake' } -ErrorAction SilentlyContinue } catch { $null = $_ }
$class = Get-CimClass -ClassName $res.ResourceType -Namespace 'root\Microsoft\Windows\DesiredStateConfiguration'
# Ansible leaves out OMI_BaseResource's own properties and read-only ones.
# The flags are compared as numbers, so no enum's truthiness matters.
$magic = 'ResourceId', 'SourceInfo', 'ModuleName', 'ModuleVersion', 'ConfigurationName'
$readOnly = [uint64][Microsoft.Management.Infrastructure.CimFlags]::ReadOnly
$key = [uint64][Microsoft.Management.Infrastructure.CimFlags]::Key
$required = [uint64][Microsoft.Management.Infrastructure.CimFlags]::Required
$out.name = $res.Name
$out.module = if ($res.Module) { $res.Module.Name } else { '' }
$out.module_version = if ($res.Module) { [string]$res.Module.Version } else { '' }
$out.properties = @($class.CimClassProperties |
    Where-Object { ($class.CimSuperClassName -ne 'OMI_BaseResource' -or $_.Name -notin $magic) -and ([uint64]$_.Flags -band $readOnly) -eq 0 } |
    ForEach-Object { @{ name = $_.Name; type = [string]$_.CimType; class = [string]$_.ReferenceClassName; key = ([uint64]$_.Flags -band $key) -ne 0; required = ([uint64]$_.Flags -band ($key -bor $required)) -ne 0 } })
$out
