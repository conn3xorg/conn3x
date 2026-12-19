# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0

# Included by apply scripts that run a native program, after the caller has
# set $A.wait_ms. The script's deadline, and the one way to run a program.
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
