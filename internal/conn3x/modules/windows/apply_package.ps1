param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#include safepath
#include download
#include runner
#include stage
#include reboot

function Invoke-Msiexec([string]$line) { Invoke-Program (Join-Path $env:WINDIR 'System32\msiexec.exe') $line }

if (-not $A.present) {
  if ($A.program) { $code = Invoke-Program $A.program $A.line } else { $code = Invoke-Msiexec ('/x ' + $A.msi + ' /qn /norestart') }
} else {
  $code = Invoke-Staged $(if ($A.exe) { '.exe' } else { '.msi' }) ([bool]$A.exe) 'package' {
    param($file, $here)
    if ($A.exe) { Invoke-Program $file $A.line } else { Invoke-Msiexec ('/i "' + $file + '" /qn /norestart ' + $A.properties) }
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
if ($restart) { Set-RebootPending }
@{ restart = $restart }
