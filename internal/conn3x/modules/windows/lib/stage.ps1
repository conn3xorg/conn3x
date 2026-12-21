# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0

# Included by apply scripts that install a downloaded or copied file, after
# safepath, download and runner. Invoke-Staged puts $A.url, or $A.source,
# into a new file named for $ext in a folder only SYSTEM and Administrators
# can write to, checks its SHA-256 is $A.sha256 through a handle it holds
# until $with returns, and returns what $with, given the file's path and its
# folder's, returns. With $alone, the file gets a new folder of its own,
# which $with may add files to and must empty again. $what names the file
# in an error.
function Invoke-Staged([string]$ext, [bool]$alone, [string]$what, [scriptblock]$with) {
  # Packages wait in a folder only SYSTEM and Administrators can write to, and
  # whose folders on the way nobody else can rename or replace.
  $admins = @(
    @{ principal = 'S-1-5-18'; mask = 0x1F01FF; flags = 3; allow = $true },
    @{ principal = 'S-1-5-32-544'; mask = 0x1F01FF; flags = 3; allow = $true })
  $own = New-Security ([Security.AccessControl.DirectorySecurity]) $admins
  $dir = Join-Path $env:ProgramData 'Conn3x'
  $stage = Join-Path $dir 'packages'
  # A folder that was already there has whatever rules it was made with, such
  # as ProgramData's, which let any user add to it. So each gets these rules
  # again, through its held handle. Reapplying them to a new one changes nothing.
  foreach ($d in $dir, $stage) {
    Lock-Folders $d -Create -Strict $own
    Assert-Folder $d $script:folder
    Set-Rules $script:folder $true $admins $true $false $null
  }
  $pkgs = $script:folder
  $here = $stage
  $sub = $null
  $name = ''
  if ($alone) {
    # An EXE runs from a folder of its own, made new (FILE_CREATE) with only
    # these rules, so no handle anyone held on packages can add a DLL beside
    # it. Held as the folders above are, without DELETE, so nobody else's
    # open needs to share deleting, and shared for no deleting, so nobody can
    # rename or remove it while it's held.
    $name = [guid]::NewGuid().ToString('N')
    $sub = [Conn3xFs]::OpenIn($pkgs, $name, 0x20081, 3, 2, 1, $own.GetSecurityDescriptorBinaryForm())
    $script:folder = $sub
    $here = Join-Path $stage $name
  }
  $leaf = [guid]::NewGuid().ToString('N') + $ext
  $file = Join-Path $here $leaf
  # Made in the held folder, not by its name, with the same access as a temp
  # file in apply_file.ps1 but shared for reading.
  $made = [Conn3xFs]::OpenIn($script:folder, $leaf, 0x17019F, 0, 2, 0x40, $null)
  $out = New-Object IO.FileStream($made, [IO.FileAccess]::ReadWrite)
  try {
    try {
      # Someone who opened the folder while they could still write to it could
      # have made it a junction while it was empty. With our file in it, not any more.
      Assert-NotLink $stage (Get-Info $pkgs)
      # What a run that died left behind. A file another run still holds can't
      # be deleted, and stays. Only now: with a file of ours in it the folder
      # can't be turned into a junction, so its name still means this folder.
      foreach ($n in [Conn3xFs]::List($pkgs)) { if ($n -ne $leaf -and $n -ne $name) { Clear-In $pkgs $n 8 } }
      if ($A.url) {
        Save-Download ([string]$A.url) $out ([long]$A.max_bytes) ([bool]$A.allow_http)
      } else {
        $in = [IO.File]::Open([string]$A.source, 'Open', 'Read', 'Read')
        try { $in.CopyTo($out) } finally { $in.Dispose() }
      }
      $out.Flush($true)
    } finally { $out.Dispose() }
    # From here until the installer is done, this handle lets others read the file
    # but not change, rename or delete it: what was hashed is what installs.
    # FILE_GENERIC_READ, shared for reading. Between the two handles nothing
    # held the file, so another run's cleanup may have deleted it.
    $read = Open-In $leaf 0x120089 1
    if (-not $read) { throw "another run removed the staged $what; run again" }
    $held = New-Object IO.FileStream($read, [IO.FileAccess]::Read)
    try {
      $sum = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($held))).Replace('-', '').ToLowerInvariant()
      if ($sum -ne $A.sha256) { throw "the $what's SHA-256 is $sum, not $($A.sha256) as configured; nothing was installed" }
      & $with $file $here
    } finally { $held.Dispose() }
  } finally {
    # DELETE, through the held folder. A file a stopped installer still holds
    # stays for the next run to clear, and the error that stopped it is the
    # one reported.
    try {
      $gone = Open-In $leaf 0x10080 7
      if ($gone) { try { [Conn3xFs]::Remove($gone) } finally { $gone.Dispose() } }
    } catch { }
    # Its folder too, once empty: let go of the hold, which shares no
    # deleting, and open it again from packages for DELETE. If anything is
    # left in it, the next run clears it.
    if ($sub) {
      $sub.Dispose()
      try {
        $gone = [Conn3xFs]::OpenIn($pkgs, $name, 0x10080, 7, 1, 1, $null)
        if ($gone) { try { [Conn3xFs]::Remove($gone) } finally { $gone.Dispose() } }
      } catch { }
    }
  }
}

# Clear-In deletes what's called $leaf in the open folder $in, through handles
# only, never by a path, which a folder swapped for a junction after it was
# listed would lead somewhere else. A file or a link goes, never what a link
# points to. A folder goes once it's empty: what's in it, listed from its
# handle, is cleared the same way. Folders are listed $depth levels below
# $leaf at most, so what's $depth + 1 levels below $in still goes. Anything
# deeper, or that can't be deleted, stays, and so does each folder above it.
function Clear-In($in, [string]$leaf, [int]$depth) {
  try {
    $h = [Conn3xFs]::OpenIn($in, $leaf, 0x10081, 7, 1, 0, $null)
    if (-not $h) { return }
    try {
      if ($depth -gt 0 -and ((Get-Info $h).Attributes -band 0x410) -eq 0x10) {
        foreach ($n in [Conn3xFs]::List($h)) { Clear-In $h $n ($depth - 1) }
      }
      [Conn3xFs]::Remove($h)
    } finally { $h.Dispose() }
  } catch { }
}
