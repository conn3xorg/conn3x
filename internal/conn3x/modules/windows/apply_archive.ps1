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
# Conn3xZip copies an entry and computes the CRC-32 of what it wrote, which
# .NET Framework's ZipArchive never checks: a damaged or short entry would
# otherwise unpack without an error.
Add-Type -TypeDefinition @'
using System.IO;
public static class Conn3xZip {
  static readonly uint[] table = MakeTable();
  static uint[] MakeTable() {
    var t = new uint[256];
    for (uint i = 0; i < 256; i++) {
      uint c = i;
      for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
      t[i] = c;
    }
    return t;
  }
  // Copy writes from into to, and returns how many bytes, with their CRC-32
  // in crc. Past most bytes it stops, returning most + 1.
  public static long Copy(Stream from, Stream to, long most, out uint crc) {
    var buf = new byte[65536];
    long n = 0;
    uint c = 0xFFFFFFFFu;
    int r;
    while ((r = from.Read(buf, 0, buf.Length)) > 0) {
      if (n + r > most) { crc = 0; return most + 1; }
      n += r;
      for (int i = 0; i < r; i++) c = table[(c ^ buf[i]) & 0xFF] ^ (c >> 8);
      to.Write(buf, 0, r);
    }
    crc = c ^ 0xFFFFFFFFu;
    return n;
  }
}
'@
$dest = [string]$A.dest
$max = [long]$A.max_bytes
# The central directory's CRC-32 of an entry: .NET Framework keeps it in a
# private field and has no property for it. Without it, nothing is unpacked.
$crcField = [IO.Compression.ZipArchiveEntry].GetField('_crc32', [Reflection.BindingFlags]'NonPublic,Instance')
if (-not $crcField) { throw "this .NET doesn't show a zip entry's CRC-32, so the entries can't be checked; nothing was unpacked" }
# GetFullPath reads an 8.3 short name as the long one, so a dest written
# with one would put every entry outside it.
if ([IO.Path]::GetFullPath($dest) -cne $dest) { throw "dest $dest isn't written as its full, long path, such as with an 8.3 short name in it; use the long name. Nothing was unpacked" }

# Test-EntryName returns an entry's path below dest, with backslashes, or
# refuses it. Fail-closed: anything Windows could read as another place is out.
function Test-EntryName([string]$name) {
  $n = $name.Replace('/', '\')
  $why = $null
  $control = $false
  foreach ($ch in $n.ToCharArray()) {
    $c = [int]$ch
    # C0 controls, DEL and C1 controls.
    if ($c -lt 0x20 -or ($c -ge 0x7F -and $c -le 0x9F)) { $control = $true; break }
  }
  if ($n.Length -eq 0) { $why = 'is empty' }
  elseif ($control) { $why = 'has a control character' }
  elseif ($n.StartsWith('\')) { $why = 'is absolute, or a UNC path' }
  elseif ($n.Contains(':')) { $why = 'has a drive letter or names a stream' }
  elseif ($n.IndexOfAny([char[]]@('<', '>', '"', '|', '?', '*')) -ge 0) { $why = 'has a character Windows does not allow in a name' }
  else {
    foreach ($s in $n.TrimEnd('\').Split('\')) {
      if ($s -eq '' -or $s -eq '.' -or $s -eq '..') { $why = 'has an empty, . or .. part'; break }
      if ($s.EndsWith(' ') -or $s.EndsWith('.')) { $why = 'has a part ending in a dot or a space, which Windows would drop'; break }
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

# Shared only for reading: nobody can change the zip while it's hashed and read.
$in = [IO.File]::Open([string]$A.src, 'Open', 'Read', 'Read')
try {
  if ($A.sha256) {
    $sum = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($in))).Replace('-', '').ToLowerInvariant()
    if ($sum -ne $A.sha256) { throw "the zip's SHA-256 is $sum, not $($A.sha256) as configured; nothing was unpacked" }
    $in.Position = 0
  }
  $zip = New-Object IO.Compression.ZipArchive($in, [IO.Compression.ZipArchiveMode]::Read)
  try {
    # .NET Framework reads every entry here, and refuses some names itself,
    # such as one with a control character or < > | " in it. Through the
    # property, PowerShell would swallow that and give $null: zero entries,
    # unpacked successfully. Called as a method, the getter throws.
    try { $entries = $zip.get_Entries() } catch { throw "the zip can't be read, so nothing was unpacked: $($_.Exception.Message)" }
    if ($null -eq $entries) { throw "the zip can't be read, so nothing was unpacked" }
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
    # By path below dest, ignoring case ordinally, as Windows does.
    $folders = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $folders[''] = $script:folder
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
    # The entry that is creates goes last, so an unpack stopped partway
    # doesn't read as done.
    $last = @($plan | Where-Object { -not $_.dir -and [string]::Equals("$dest\$($_.rel)", [string]$A.creates, [StringComparison]::OrdinalIgnoreCase) })
    $plan = @($plan | Where-Object { $last -notcontains $_ }) + $last
    $written = [long]0
    foreach ($x in $plan) {
      $p = Get-Folder $x.up -Create
      if ($x.dir) { continue }
      # FILE_GENERIC_READ and FILE_GENERIC_WRITE, DELETE, no sharing,
      # FILE_CREATE and FILE_NON_DIRECTORY_FILE, with the folder's inherited
      # rules. No write-through and no flush to disk: they cost a file
      # 10 ms, and a crash mid-unpack is put right by applying again.
      $th = [Conn3xFs]::OpenIn($p, '.conn3x-' + [guid]::NewGuid().ToString('N') + '.tmp', 0x17019F, 0, 2, 0x40, $null)
      $out = New-Object IO.FileStream($th, [IO.FileAccess]::ReadWrite)
      try {
        try {
          $s = $x.entry.Open()
          $crc = [uint32]0
          try {
            # A zip's sizes and data are only its claim: what's written is
            # counted and checked against them, before the rename.
            $n = [Conn3xZip]::Copy($s, $out, [Math]::Min($x.entry.Length, $max - $written), [ref]$crc)
          } finally { $s.Dispose() }
          $written += $n
          $quoted = ConvertTo-Json $x.entry.FullName
          if ($n -gt $x.entry.Length -or $written -gt $max) { throw "the zip's entry $quoted is bigger than it says, or than max_size_mb allows" }
          if ($n -ne $x.entry.Length) { throw "the zip's entry $quoted is $n bytes, not the $($x.entry.Length) it says: the zip is damaged" }
          if ($crc -ne [uint32]$crcField.GetValue($x.entry)) { throw "the zip's entry $quoted doesn't match its CRC-32: the zip is damaged" }
          $out.Flush()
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
