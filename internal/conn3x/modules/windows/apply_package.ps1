param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#include safepath
#include download

# Everything here ends by this deadline, which Go sets short of the step's
# timeout, so a hang fails with a message rather than a dropped connection.
$deadline = [DateTime]::UtcNow.AddMilliseconds([double]$A.wait_ms)
$script:job = $null
function Get-Left { [int][Math]::Min([double][int]::MaxValue, [Math]::Max(0.0, ($deadline - [DateTime]::UtcNow).TotalMilliseconds)) }

# Conn3xJob starts a program in a job object of its own, so whatever it
# starts is in the job too, and stopping the job stops exactly that tree:
# no guessing from parent process IDs, which Windows reuses. It's started
# suspended and joins the job before it runs a line. It inherits no handle
# at all and has no console or standard handles, so it can't hold the SSH
# session's pipes open or wait on a prompt. Stopping the job is only for a
# timeout: an installer may hand over to a copy of itself and exit, and that
# copy has to be left to finish.
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
public sealed class Conn3xJob : IDisposable {
  // Public, as Conn3xFs.Info is: Add-Type treats the warning a private
  // struct's never-assigned fields raise as an error.
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct StartupInfo {
    public int Cb; public string Reserved, Desktop, Title;
    public int X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
    public short Show, Reserved2; public IntPtr Reserved3, StdIn, StdOut, StdErr;
  }
  [StructLayout(LayoutKind.Sequential)]
  public struct ProcessInfo { public IntPtr Process, Thread; public int Pid, Tid; }
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string dir, ref StartupInfo si, out ProcessInfo pi);
  [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr CreateJobObjectW(IntPtr sa, IntPtr name);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateJobObject(IntPtr job, uint code);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr process, uint code);
  [DllImport("kernel32.dll", SetLastError = true)] static extern uint ResumeThread(IntPtr thread);
  [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr process, out int code);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  IntPtr job, process;

  public static Conn3xJob Start(string exe, string line) {
    var j = new Conn3xJob();
    j.job = CreateJobObjectW(IntPtr.Zero, IntPtr.Zero);
    if (j.job == IntPtr.Zero) throw new Win32Exception();
    // STARTF_USESTDHANDLES, every handle null.
    var si = new StartupInfo { Cb = Marshal.SizeOf(typeof(StartupInfo)), Flags = 0x100 };
    var cmd = new StringBuilder("\"" + exe + "\"" + (line.Length > 0 ? " " + line : ""));
    ProcessInfo pi;
    // No handles inherited; CREATE_SUSPENDED | DETACHED_PROCESS.
    if (!CreateProcessW(exe, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x4 | 0x8, IntPtr.Zero, null, ref si, out pi)) {
      int e = Marshal.GetLastWin32Error(); j.Dispose(); throw new Win32Exception(e);
    }
    j.process = pi.Process;
    if (!AssignProcessToJobObject(j.job, pi.Process)) {
      int e = Marshal.GetLastWin32Error(); TerminateProcess(pi.Process, 1); CloseHandle(pi.Thread); j.Dispose(); throw new Win32Exception(e);
    }
    ResumeThread(pi.Thread);
    CloseHandle(pi.Thread);
    return j;
  }
  // Wait reports whether the program itself exited within ms.
  public bool Wait(int ms) {
    uint r = WaitForSingleObject(process, (uint)Math.Max(0, ms));
    if (r == 0xFFFFFFFF) throw new Win32Exception();
    return r == 0;
  }
  public int ExitCode { get { int c; if (!GetExitCodeProcess(process, out c)) throw new Win32Exception(); return c; } }
  // Kill stops every process in the job, and gives the program five seconds to be gone.
  public void Kill() { TerminateJobObject(job, 1); WaitForSingleObject(process, 5000); }
  public void Dispose() {
    if (process != IntPtr.Zero) { CloseHandle(process); process = IntPtr.Zero; }
    if (job != IntPtr.Zero) { CloseHandle(job); job = IntPtr.Zero; }
  }
}
'@

# The one way this module runs a native program: straight to CreateProcess,
# never through cmd.exe or PowerShell. The line was built or checked in Go: a
# GUID, a path below, quoted properties or arguments, or an uninstall command
# whose program is an absolute path. Its job stays in $script:job, so the
# wait for its key below can stop what it handed over to as well.
function Invoke-Program([string]$exe, [string]$line) {
  if ((Get-Left) -lt 1000) { throw "no time was left of the step's timeout to start $exe; nothing ran" }
  $script:job = [Conn3xJob]::Start($exe, $line)
  if (-not $script:job.Wait((Get-Left))) {
    $script:job.Kill()
    if ($exe -like '*\msiexec.exe') { throw "msiexec was still running at the step's timeout, less a margin. Conn3x stopped it, but the Windows Installer service may still finish or roll back the installation: check before running this again" }
    throw "$exe was still running at the step's timeout, less a margin. Conn3x stopped it and every process it started, which may leave a partial install"
  }
  # A method call, not the property: PowerShell would swallow the
  # property getter's exception and give $null.
  $script:job.get_ExitCode()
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
    # it. Held as the folders above are, without DELETE, so nobody else's
    # open needs to share deleting, and shared for no deleting, so nobody can
    # rename or remove it while it's held.
    $name = [guid]::NewGuid().ToString('N')
    $sub = [Conn3xFs]::OpenIn($pkgs, $name, 0x20081, 3, 2, 1, $own.GetSecurityDescriptorBinaryForm())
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

$restart = $code -eq 3010 -or $code -eq 1641
$who = if ($A.program -or ($A.exe -and $A.present)) { 'the installer' } else { 'msiexec' }
if (-not $restart -and @($A.success) -notcontains $code) {
  if ($code -eq 1618 -and $who -eq 'msiexec') { throw 'another installation is running (msiexec 1618); try again when it ends' }
  throw "$who exited with $code"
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
# Still waiting at the deadline: stop what the installer handed over to.
if ($A.exe -and $script:job -and (Test-Listed) -ne [bool]$A.present -and [DateTime]::UtcNow -ge $deadline) { $script:job.Kill() }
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
