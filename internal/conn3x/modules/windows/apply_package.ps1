param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#include safepath
#include download

# Everything here ends by this deadline, which Go sets short of the step's
# timeout, so a hang fails with a message rather than a dropped connection.
$deadline = [DateTime]::UtcNow.AddMilliseconds([double]$A.wait_ms)
function Get-Left { [Math]::Max(0, [int]($deadline - [DateTime]::UtcNow).TotalMilliseconds) }

# Stop-Tree stops a process and everything it started that is still running.
function Stop-Tree([int]$id) {
  foreach ($c in @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $id")) { Stop-Tree ([int]$c.ProcessId) }
  Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
}

# The one way this module runs a native program: straight to CreateProcess,
# never through cmd.exe or PowerShell. The line was built or checked in Go: a
# GUID, a path below, quoted properties or arguments, or an uninstall command
# whose program is an absolute path. Its standard handles are pipes of its
# own, not the SSH session's: stdin closed at once, so nothing waits on a
# prompt, and output read in the background, so a process it leaves running
# can't hold the session open. Only its own exit is waited for.
function Invoke-Program([string]$exe, [string]$line) {
  $psi = New-Object Diagnostics.ProcessStartInfo($exe, $line)
  $psi.UseShellExecute = $false
  $psi.RedirectStandardInput = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $p = [Diagnostics.Process]::Start($psi)
  $p.StandardInput.Close()
  $out = $p.StandardOutput.ReadToEndAsync()
  $err = $p.StandardError.ReadToEndAsync()
  if (-not $p.WaitForExit((Get-Left))) {
    Stop-Tree $p.Id
    throw "$exe was still running at the step's timeout, less a margin; Conn3x stopped it and what it started"
  }
  $script:said = (@($out, $err) | Where-Object { $_.IsCompleted } | ForEach-Object { $_.Result.Trim() } | Where-Object { $_ }) -join "`n"
  $p.ExitCode
}
function Invoke-Msiexec([string]$line) { Invoke-Program (Join-Path $env:WINDIR 'System32\msiexec.exe') $line }

if (-not $A.present) {
  if ($A.program) { $code = Invoke-Program $A.program $A.line } else { $code = Invoke-Msiexec ('/x ' + $A.msi + ' /qn /norestart') }
} else {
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
  if ($A.exe) {
    # An EXE runs from a folder of its own, made new (FILE_CREATE) with only
    # these rules, so no handle anyone held on packages can add a DLL beside
    # it. Held with DELETE, to remove it after, and shared for no deleting.
    $name = [guid]::NewGuid().ToString('N')
    $sub = [Conn3xFs]::OpenIn($pkgs, $name, 0x30081, 3, 2, 1, $own.GetSecurityDescriptorBinaryForm())
    $script:folder = $sub
    $here = Join-Path $stage $name
  }
  $leaf = [guid]::NewGuid().ToString('N') + $(if ($A.exe) { '.exe' } else { '.msi' })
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
      foreach ($f in [IO.Directory]::GetFiles($stage)) { if ($f -ne $file) { try { [IO.File]::Delete($f) } catch { } } }
      foreach ($f in [IO.Directory]::GetDirectories($stage)) { if ($f -ne $here) { try { [IO.Directory]::Delete($f, $true) } catch { } } }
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
    # FILE_GENERIC_READ, shared for reading.
    $held = New-Object IO.FileStream((Open-In $leaf 0x120089 1), [IO.FileAccess]::Read)
    try {
      $sum = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($held))).Replace('-', '').ToLowerInvariant()
      if ($sum -ne $A.sha256) { throw "the package's SHA-256 is $sum, not $($A.sha256) as configured; nothing was installed" }
      if ($A.exe) { $code = Invoke-Program $file $A.line } else { $code = Invoke-Msiexec ('/i "' + $file + '" /qn /norestart ' + $A.properties) }
    } finally { $held.Dispose() }
  } finally {
    # DELETE, through the held folder.
    $gone = Open-In $leaf 0x10080 7
    if ($gone) { try { [Conn3xFs]::Remove($gone) } finally { $gone.Dispose() } }
    # Its folder too, once empty; if anything is left in it, the next run clears it.
    if ($sub) { try { [Conn3xFs]::Remove($sub) } catch { } finally { $sub.Dispose() } }
  }
}

$restart = $code -eq 3010 -or $code -eq 1641
$who = if ($A.program -or ($A.exe -and $A.present)) { 'the installer' } else { 'msiexec' }
if (-not $restart -and @($A.success) -notcontains $code) {
  if ($code -eq 1618 -and $who -eq 'msiexec') { throw 'another installation is running (msiexec 1618); try again when it ends' }
  $tail = if ($script:said) { ': ' + $(if ($script:said.Length -gt 2000) { $script:said.Substring($script:said.Length - 2000) } else { $script:said }) } else { '' }
  throw "$who exited with $code$tail"
}
function Test-Listed {
  foreach ($v in 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\') {
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($v + $A.product_code, $false)
    if ($k) { $k.Close(); return $true }
  }
  $false
}
# An EXE often starts a copy of itself, or another installer, and exits, so
# its key can come or go a little after it does. Five minutes at most, and
# never past the deadline.
$until = [DateTime]::UtcNow.AddMinutes(5)
if ($until -gt $deadline) { $until = $deadline }
while ($A.exe -and (Test-Listed) -ne [bool]$A.present -and [DateTime]::UtcNow -lt $until) { Start-Sleep -Seconds 2 }
if ($restart) {
  # Volatile: the key goes with the next boot. windows_reboot's check finds it,
  # so a run that stops before its reboot step plans that reboot next time.
  # The parent first, as an ordinary key: made in the same call, it would be
  # volatile too, and take anything else Conn3x keeps there with it.
  $parent = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\Conn3x')
  try {
    $k = $parent.CreateSubKey('RebootRequired', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::Volatile)
    $k.Close()
  } finally { $parent.Close() }
}
@{ restart = $restart }
