param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#include safepath
#include download
#include runner
#include stage
#include reboot
# The Windows Update Standalone Installer fails in a remote session, so, as
# Ansible's win_hotfix does, the .msu is expanded and the updates inside it
# go to DISM, which before Windows 11 21H2 takes an .msu only offline. An .msu holds
# Windows Update metadata (WSUSSCAN.cab), one .cab per update, an .xml that
# lists them and a properties file (KB934307). DISM installs packages in
# the order given, and takes dependent packages best in one command.
$dism = Join-Path $env:WINDIR 'System32\dism.exe'
$script:ids = @()
$script:before = @()
$script:pending = @()

# Test-PlainName: letters, digits, . _ and - only (and ~ with -Tilde, for a
# DISM package identity), not starting with a dot, so no path or stream fits
# in it. A device name, such as CON or COM1, with or without an extension,
# is refused too.
function Test-PlainName([string]$n, [switch]$Tilde) {
  if ($n.Length -lt 1 -or $n.Length -gt 255 -or $n[0] -eq '.') { return $false }
  foreach ($c in $n.ToCharArray()) {
    $o = [int]$c
    if (-not (($o -ge 0x61 -and $o -le 0x7A) -or ($o -ge 0x41 -and $o -le 0x5A) -or ($o -ge 0x30 -and $o -le 0x39) -or $o -eq 0x2E -or $o -eq 0x5F -or $o -eq 0x2D -or ($Tilde -and $o -eq 0x7E))) { return $false }
  }
  $stem = $n.Split('.')[0]
  if (@('CON', 'PRN', 'AUX', 'NUL') -contains $stem) { return $false }
  if ($stem.Length -eq 4 -and @('COM', 'LPT') -contains $stem.Substring(0, 3) -and '0123456789'.IndexOf($stem[3]) -ge 0) { return $false }
  $true
}

# Get-CabNames lists the files a cabinet holds, from its own directory
# (CFHEADER, then CFFILE entries), so a name with a path in it is refused
# before expand.exe writes anything. $what names the cabinet in an error.
function Get-CabNames([string]$path, [string]$what = 'the .msu') {
  $fs = [IO.File]::Open($path, 'Open', 'Read', 'Read')
  try {
    $br = New-Object IO.BinaryReader($fs)
    $magic = $br.ReadBytes(5)
    if ([Text.Encoding]::ASCII.GetString($magic) -eq 'MSWIM') {
      throw "WIM-format .msu files (Windows Server 2025 cumulative and checkpoint updates) aren't supported yet; nothing was installed"
    }
    if ($magic.Length -lt 4 -or [BitConverter]::ToUInt32($magic, 0) -ne 0x4643534D) { throw "$what isn't a cabinet; nothing was installed" } # MSCF
    $fs.Position = 30
    # cfhdrPREV_CABINET or cfhdrNEXT_CABINET: one of a set, whose files the
    # other cabinets hold. An .msu, and an update in it, stands alone.
    if ($br.ReadUInt16() -band 3) { throw "$what is one of a set of cabinets; nothing was installed" }
    $fs.Position = 16
    $files = $br.ReadUInt32() # coffFiles
    $fs.Position = 28
    $count = $br.ReadUInt16() # cFiles
    $fs.Position = $files
    for ($i = 0; $i -lt $count; $i++) {
      if (($i -band 255) -eq 0 -and (Get-Left) -le 0) { throw "the step's time ran out reading $what's file list; nothing was installed" }
      [void]$br.ReadBytes(16) # cbFile, uoffFolderStart, iFolder, date, time, attribs
      $b = New-Object Collections.Generic.List[byte]
      while (($c = $br.ReadByte()) -ne 0) {
        if ($b.Count -ge 256) { throw "$what holds a name too long for a file; nothing was installed" }
        $b.Add($c)
      }
      [Text.Encoding]::UTF8.GetString($b.ToArray())
    }
  } finally { $fs.Dispose() }
}

# Get-PackageState is the state DISM lists a package in, or $null.
function Get-PackageState([string]$id) {
  try { [string](Get-WindowsPackage -Online -PackageName $id).PackageState } catch { $null }
}

if (-not $A.present) {
  # Each name came from this host's DISM package list, and Go checked it.
  $code = Invoke-Program $dism ('/Online /Remove-Package /NoRestart /Quiet' + (-join @($A.packages | ForEach-Object { ' /PackageName:' + $_ })))
} else {
  $code = Invoke-Staged '.msu' $true 'hotfix' {
    param($file, $here)
    $leaf = [IO.Path]::GetFileName($file)
    $made = @()
    try {
      $names = @(Get-CabNames $file)
      foreach ($n in $names) {
        if (-not (Test-PlainName $n)) { throw "the .msu holds $(ConvertTo-Json $n), which isn't a plain file name; nothing was installed" }
      }
      # Only expand writes into this folder, which is new and held, and only
      # SYSTEM and Administrators can write to it.
      $x = Invoke-Program (Join-Path $env:WINDIR 'System32\expand.exe') ('-F:* "' + $file + '" "' + $here + '"')
      $made = @([IO.Directory]::GetFileSystemEntries($here) | ForEach-Object { [IO.Path]::GetFileName($_) } | Where-Object { $_ -ne $leaf })
      if ($x -ne 0) { throw "expand.exe exited with $x; nothing was installed" }
      foreach ($m in $made) {
        if ($names -notcontains $m) { throw "expand.exe wrote $(ConvertTo-Json $m), which the .msu doesn't list; nothing was installed" }
      }
      # The properties file names the KB: it must be the step's.
      $txt = @($made | Where-Object { $_.EndsWith('.txt', [StringComparison]::OrdinalIgnoreCase) })
      $xml = @($made | Where-Object { $_.EndsWith('.xml', [StringComparison]::OrdinalIgnoreCase) })
      if ($txt.Count -ne 1 -or $xml.Count -ne 1) { throw "the .msu doesn't hold one properties file and one .xml, as an .msu does; nothing was installed" }
      $kb = $null
      foreach ($l in [IO.File]::ReadAllLines((Join-Path $here $txt[0]))) {
        $k, $v = $l.Split('=', 2)
        if ($k.Trim() -eq 'KB Article Number' -and $v) { $kb = 'KB' + $v.Trim().Trim('"') }
      }
      if ($kb -ne $A.kb) { throw "the .msu is $(if ($kb) { $kb } else { 'for no KB' }), not $($A.kb); nothing was installed" }
      # The .xml lists the updates' .cab files, in order. Each has to be a
      # plain .cab name, not the metadata, and one expand wrote here: no
      # other file can be installed.
      $settings = New-Object Xml.XmlReaderSettings
      $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
      $settings.XmlResolver = $null
      $r = [Xml.XmlReader]::Create((Join-Path $here $xml[0]), $settings)
      try { $doc = New-Object Xml.XmlDocument; $doc.Load($r) } finally { $r.Close() }
      $cabs = New-Object Collections.ArrayList
      foreach ($p in $doc.GetElementsByTagName('package')) {
        # The .xml only lists the updates and their order: its identity for
        # a cumulative update is a placeholder, Multiple_Packages 0.0.0.0.
        $src = $p.GetElementsByTagName('source')
        if ($src.Count -ne 1) { throw "the .msu's .xml has a package without one source; nothing was installed" }
        $loc = [string]$src[0].GetAttribute('location')
        $cab = $loc.Substring($loc.LastIndexOf('\') + 1)
        $plain = $cab.Length -gt 4 -and $cab.EndsWith('.cab', [StringComparison]::OrdinalIgnoreCase) -and (Test-PlainName $cab)
        if (-not $plain -or $cab -eq 'WSUSSCAN.cab' -or $made -notcontains $cab -or $cabs -contains $cab) {
          throw "the .msu's .xml names $(ConvertTo-Json $loc), not a .cab update it holds; nothing was installed"
        }
        [void]$cabs.Add($cab)
      }
      # Each update's identity is its own update.mum's, the name DISM lists
      # the package under once it's in: name~publicKeyToken~architecture~
      # language~version, the language empty when it's neutral. A cumulative
      # update's is Package_for_RollupFix~..., with no KB in it. Each
      # update.mum comes out with expand.exe, into a new folder of its own
      # inside this one, made with the same rules ($own, from Invoke-Staged).
      $ids = New-Object Collections.ArrayList
      for ($i = 0; $i -lt $cabs.Count; $i++) {
        $cab = $cabs[$i]
        $inner = @(Get-CabNames (Join-Path $here $cab) "the .msu's $cab")
        # An update's .cab holds folders of files, but each name has to stay
        # inside it, and its update.mum has to be the only one, at the top:
        # expand -F:update.mum takes every file of that name, path and all.
        # A name may hold two dots, as Windows shortens a long part, such as
        # amd64_deployment-4bc5e747..ee930496d8b4658bcdb_...manifest; only a
        # whole part of . or .., or an empty one, moves out of place.
        foreach ($n in $inner) {
          $steps = $n.Split([char[]]@('\', '/'))
          if ($n.StartsWith('\') -or $n.StartsWith('/') -or $n.Contains(':') -or $steps -contains '..' -or $steps -contains '.' -or $steps -contains '') { throw "the .msu's $cab holds $(ConvertTo-Json $n), which climbs out of where it's expanded; nothing was installed" }
        }
        $mums = @($inner | Where-Object { $_.Split([char[]]@('\', '/'))[-1] -eq 'update.mum' })
        if ($mums.Count -ne 1 -or $mums[0] -ne 'update.mum') { throw "the .msu's $cab doesn't hold one update.mum, at the top, as every update does; nothing was installed" }
        $mumDir = 'mum' + $i
        $mh = [Conn3xFs]::OpenIn($script:folder, $mumDir, 0x20081, 3, 2, 1, $own.GetSecurityDescriptorBinaryForm())
        $mumMade = $false
        try {
          $x = Invoke-Program (Join-Path $env:WINDIR 'System32\expand.exe') ('-F:update.mum "' + (Join-Path $here $cab) + '" "' + (Join-Path $here $mumDir) + '"')
          $mumMade = $true
          $got = @([IO.Directory]::GetFileSystemEntries((Join-Path $here $mumDir)) | ForEach-Object { [IO.Path]::GetFileName($_) })
          if ($x -ne 0 -or $got.Count -ne 1 -or $got[0] -ne 'update.mum') { throw "expand.exe didn't give $cab's update.mum alone; nothing was installed" }
          $r = [Xml.XmlReader]::Create((Join-Path (Join-Path $here $mumDir) 'update.mum'), $settings)
          try { $mum = New-Object Xml.XmlDocument; $mum.Load($r) } finally { $r.Close() }
          $who = @(foreach ($n in $mum.DocumentElement.ChildNodes) { if ($n.LocalName -eq 'assemblyIdentity') { $n } })
          if ($who.Count -ne 1) { throw "$cab's update.mum has no one assemblyIdentity; nothing was installed" }
          $ident = $who[0] # not $a: PowerShell would read it as the script's $A
          $lang = [string]$ident.GetAttribute('language')
          if ($lang -eq 'neutral') { $lang = '' }
          $parts = @([string]$ident.GetAttribute('name'), [string]$ident.GetAttribute('publicKeyToken'), [string]$ident.GetAttribute('processorArchitecture'), [string]$ident.GetAttribute('version'))
          $id = $parts[0] + '~' + $parts[1] + '~' + $parts[2] + '~' + $lang + '~' + $parts[3]
          if (@($parts | Where-Object { -not $_ }).Count -or -not (Test-PlainName $id -Tilde)) { throw "$cab's update.mum gives no plain identity; nothing was installed" }
          # A servicing stack's package is permanent: Windows never removes
          # it, so it's never one to remember, check for, or remove. Either
          # the manifest or its package says so.
          $permanent = [string]$mum.DocumentElement.GetAttribute('permanence') -eq 'permanent'
          foreach ($n in $mum.DocumentElement.ChildNodes) {
            if ($n.LocalName -eq 'package' -and [string]$n.GetAttribute('permanence') -eq 'permanent') { $permanent = $true }
          }
          if (-not $permanent) { [void]$ids.Add($id) }
        } finally {
          if ($mumMade) {
            try {
              $gone = [Conn3xFs]::OpenIn($mh, 'update.mum', 0x10080, 7, 1, 0, $null)
              if ($gone) { try { [Conn3xFs]::Remove($gone) } finally { $gone.Dispose() } }
            } catch { }
          }
          $mh.Dispose()
          try {
            $gone = [Conn3xFs]::OpenIn($script:folder, $mumDir, 0x10080, 7, 1, 1, $null)
            if ($gone) { try { [Conn3xFs]::Remove($gone) } finally { $gone.Dispose() } }
          } catch { }
        }
      }
      $script:ids = $ids
      # What was in before is someone else's to remember, unless it's all
      # waiting for a reboot: since the KB read as missing, that's this
      # update from an earlier try whose result was lost.
      $script:before = @($ids | Where-Object { (Get-PackageState $_) -eq 'Installed' })
      $script:pending = @($ids | Where-Object { (Get-PackageState $_) -eq 'InstallPending' })
      if (-not $cabs.Count) { throw "the .msu's .xml names no .cab update; nothing was installed" }
      Invoke-Program $dism ('/Online /Add-Package /NoRestart /Quiet' + (-join @($cabs | ForEach-Object { ' "/PackagePath:' + (Join-Path $here $_) + '"' })))
    } finally {
      # Empty the folder, through its held handle, so Invoke-Staged can remove it.
      foreach ($m in $made) {
        try {
          $gone = Open-In $m 0x10080 7
          if ($gone) { try { [Conn3xFs]::Remove($gone) } finally { $gone.Dispose() } }
        } catch { }
      }
    }
  }
}

# 3010 is ERROR_SUCCESS_REBOOT_REQUIRED; 0x800F081E is CBS_E_NOT_APPLICABLE.
$restart = $code -eq 3010
if ($code -eq -2146498530) { throw "the update doesn't apply to this host (DISM 0x800F081E); nothing was installed" }
if ($code -ne 0 -and -not $restart) { throw ("dism.exe exited with 0x{0:X8}" -f $code) }
# Each package the .msu carried must now be installed, or wait for the
# reboot: one that failed in a set of several fails the step. A removal
# that waits for the reboot is done as far as this step goes, and the
# reboot is recorded for windows_reboot to do.
$packages = @()
if ($A.present) {
  foreach ($id in $script:ids) {
    $state = Get-PackageState $id
    if ($state -ne 'Installed' -and $state -ne 'InstallPending') { throw "DISM finished, but its package $id is $(if ($state) { $state } else { 'not listed' })" }
  }
  $packages = @($script:ids | Where-Object { $script:before -notcontains $_ -and $script:pending -notcontains $_ })
  if (-not $packages.Count) { $packages = @($script:pending) }
} else {
  foreach ($id in $A.packages) {
    if ((Get-PackageState $id) -eq 'UninstallPending') { $restart = $true }
  }
}
if ($restart) { Set-RebootPending }
@{ restart = $restart; packages = $packages }
