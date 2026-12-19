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

# Test-PlainName: letters, digits, . _ and - only, not starting with a dot,
# so no path, stream or device trick fits in it.
function Test-PlainName([string]$n) {
  if ($n.Length -lt 1 -or $n.Length -gt 255 -or $n[0] -eq '.') { return $false }
  foreach ($c in $n.ToCharArray()) {
    $o = [int]$c
    if (-not (($o -ge 0x61 -and $o -le 0x7A) -or ($o -ge 0x41 -and $o -le 0x5A) -or ($o -ge 0x30 -and $o -le 0x39) -or $o -eq 0x2E -or $o -eq 0x5F -or $o -eq 0x2D)) { return $false }
  }
  $true
}

# Get-CabNames lists the files a cabinet holds, from its own directory
# (CFHEADER, then CFFILE entries), so a name with a path in it is refused
# before expand.exe writes anything.
function Get-CabNames([string]$path) {
  $fs = [IO.File]::Open($path, 'Open', 'Read', 'Read')
  try {
    $br = New-Object IO.BinaryReader($fs)
    if ($br.ReadUInt32() -ne 0x4643534D) { throw "the .msu isn't a cabinet; nothing was installed" } # MSCF
    $fs.Position = 16
    $files = $br.ReadUInt32() # coffFiles
    $fs.Position = 28
    $count = $br.ReadUInt16() # cFiles
    $fs.Position = $files
    for ($i = 0; $i -lt $count; $i++) {
      [void]$br.ReadBytes(16) # cbFile, uoffFolderStart, iFolder, date, time, attribs
      $b = New-Object Collections.Generic.List[byte]
      while (($c = $br.ReadByte()) -ne 0) {
        if ($b.Count -ge 256) { throw "the .msu holds a name too long for a file; nothing was installed" }
        $b.Add($c)
      }
      [Text.Encoding]::UTF8.GetString($b.ToArray())
    }
  } finally { $fs.Dispose() }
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
      foreach ($n in $doc.GetElementsByTagName('source')) {
        $loc = [string]$n.GetAttribute('location')
        $cab = $loc.Substring($loc.LastIndexOf('\') + 1)
        $plain = $cab.Length -gt 4 -and $cab.EndsWith('.cab', [StringComparison]::OrdinalIgnoreCase) -and (Test-PlainName $cab)
        if (-not $plain -or $cab -eq 'WSUSSCAN.cab' -or $made -notcontains $cab -or $cabs -contains $cab) {
          throw "the .msu's .xml names $(ConvertTo-Json $loc), not a .cab update it holds; nothing was installed"
        }
        [void]$cabs.Add($cab)
      }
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
if ($restart) { Set-RebootPending }
@{ restart = $restart }
