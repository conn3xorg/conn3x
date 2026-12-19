param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#include safepath
# Unpacks a zip entry by entry, never with a whole-zip extractor from .NET or
# PowerShell, so each entry is checked. Every entry's name, the count and
# the declared sizes are checked, and every folder already there on the way
# is opened and checked, before anything is written. Folders are held from
# dest down, each opened from the handle on the one above without following a
# link, so a junction made inside dest can't send a write elsewhere. Each file
# goes into a temp file in its held folder and is renamed over its name, as
# apply_download.ps1 does, with the rules it inherits there.
Add-Type -AssemblyName System.IO.Compression
$dest = [string]$A.dest
$max = [long]$A.max_bytes

# Test-EntryName returns an entry's path below dest, with backslashes, or
# refuses it. Fail-closed: anything Windows could read as another place is out.
function Test-EntryName([string]$name) {
  $n = $name.Replace('/', '\')
  $why = $null
  if ($n.Length -eq 0) { $why = 'is empty' }
  elseif ($n -match '[\x00-\x1f\x7f]') { $why = 'has a control character' }
  elseif ($n.StartsWith('\')) { $why = 'is absolute, or a UNC path' }
  elseif ($n.Contains(':')) { $why = 'has a drive letter or names a stream' }
  elseif ($n -match '[<>"|?*]') { $why = 'has a character Windows does not allow in a name' }
  else {
    foreach ($s in $n.TrimEnd('\').Split('\')) {
      if ($s -eq '' -or $s -eq '.' -or $s -eq '..') { $why = 'has an empty, . or .. part'; break }
      if ($s -match '[ .]$') { $why = 'has a part ending in a dot or a space, which Windows would drop'; break }
      if ($s -match '^(?i:con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³])( *\..*)?$') { $why = 'names a device'; break }
    }
  }
  if (-not $why) {
    $full = [IO.Path]::GetFullPath([IO.Path]::Combine($dest, $n))
    if (-not $full.StartsWith($dest + '\', [StringComparison]::OrdinalIgnoreCase)) { $why = 'lands outside dest' }
  }
  if ($why) { throw "the zip's entry $(ConvertTo-Json $name) $why; nothing was unpacked" }
  $n
}


# Get-Folder returns the held folder at a path below dest, opened from the
# one above it without following a link. Without -Create, a missing one is
# $null; one that's a link, or not a folder, is refused.
function Get-Folder([string]$rel, [switch]$Create) {
  if ($folders.ContainsKey($rel)) { return $folders[$rel] }
  $i = $rel.LastIndexOf('\')
  $up = if ($i -lt 0) { '' } else { $rel.Substring(0, $i) }
  $p = Get-Folder $up -Create:$Create
  if (-not $p) { return $null }
  # FILE_OPEN_IF or FILE_OPEN, FILE_DIRECTORY_FILE, shared for reading and
  # writing but not deleting, so nobody renames it while it's held.
  $h = [Conn3xFs]::OpenIn($p, $rel.Substring($i + 1), 0x20081, 3, $(if ($Create) { 3 } else { 1 }), 1, $null)
  if (-not $h) { return $null }
  [void]$script:held.Add($h)
  $info = Get-Info $h
  Assert-NotLink "$dest\$rel" $info
  if (-not ($info.Attributes -band 0x10)) { throw "$dest\$rel is not a folder" }
  $folders[$rel] = $h
  $h
}

$in = [IO.File]::Open([string]$A.src, 'Open', 'Read', 'Read')
try {
  $zip = New-Object IO.Compression.ZipArchive($in, [IO.Compression.ZipArchiveMode]::Read)
  try {
    $entries = $zip.Entries
    if ($entries.Count -gt [int]$A.max_entries) { throw "the zip has $($entries.Count) entries, more than max_entries allows; nothing was unpacked" }
    # Everything is checked first: the names and sizes, before even dest is
    # made, and then what's already there.
    $names = New-Object Collections.ArrayList
    $total = [long]0
    foreach ($e in $entries) {
      [void]$names.Add((Test-EntryName $e.FullName))
      $total += $e.Length
      if ($total -gt $max) { throw "the zip unpacks to more than max_size_mb allows; nothing was unpacked" }
    }
    Lock-Folders $dest -Create
    $folders = @{ '' = $script:folder } # by path below dest; a PowerShell hashtable ignores case, as Windows does
    $plan = New-Object Collections.ArrayList
    for ($k = 0; $k -lt $entries.Count; $k++) {
      $e = $entries[$k]
      $rel = $names[$k]
      $dir = $rel.EndsWith('\')
      $rel = $rel.TrimEnd('\')
      $i = $rel.LastIndexOf('\')
      $up = if ($dir) { $rel } elseif ($i -lt 0) { '' } else { $rel.Substring(0, $i) }
      $p = Get-Folder $up
      if (-not $dir -and $p) {
        $h = [Conn3xFs]::OpenIn($p, $rel.Substring($i + 1), 0x80, 7, 1, 0, $null)
        if ($h) {
          try { if ((Get-Info $h).Attributes -band 0x10) { throw "$dest\$rel is a folder, and the zip has a file there; nothing was unpacked" } } finally { $h.Dispose() }
        }
      }
      [void]$plan.Add(@{ entry = $e; dir = $dir; up = $up; leaf = $rel.Substring($i + 1); rel = $rel })
    }
    $buf = New-Object byte[] 65536
    $written = [long]0
    foreach ($x in $plan) {
      $p = Get-Folder $x.up -Create
      if ($x.dir) { continue }
      # FILE_GENERIC_READ and FILE_GENERIC_WRITE, DELETE, no sharing,
      # FILE_CREATE, FILE_WRITE_THROUGH and FILE_NON_DIRECTORY_FILE, with the
      # folder's inherited rules.
      $th = [Conn3xFs]::OpenIn($p, '.conn3x-' + [guid]::NewGuid().ToString('N') + '.tmp', 0x17019F, 0, 2, 0x42, $null)
      $out = New-Object IO.FileStream($th, [IO.FileAccess]::ReadWrite)
      try {
        try {
          $s = $x.entry.Open()
          try {
            # A zip's sizes are its own claim: what's written is counted too.
            $mine = [long]0
            while (($n = $s.Read($buf, 0, $buf.Length)) -gt 0) {
              $mine += $n
              $written += $n
              if ($mine -gt $x.entry.Length -or $written -gt $max) { throw "the zip's entry $(ConvertTo-Json $x.entry.FullName) is bigger than it says, or than max_size_mb allows" }
              $out.Write($buf, 0, $n)
            }
          } finally { $s.Dispose() }
          $out.Flush($true)
          # One step, replacing a name, not following it.
          [Conn3xFs]::RenameTo($th, $x.leaf)
        } catch {
          [Conn3xFs]::Remove($th)
          throw
        }
      } finally { $out.Dispose() }
    }
  } finally { $zip.Dispose() }
} finally { $in.Dispose() }
@{ entries = $plan.Count }
