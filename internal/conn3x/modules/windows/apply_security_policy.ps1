param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# secedit sets the one key in the INF the module built. Its files go in a new
# folder under the Windows folder, where only administrators can make one,
# created with a DACL for SYSTEM and Administrators alone, so no other user
# can read them or swap the INF before secedit reads it. The folder is
# deleted however secedit ends.
$dir = $env:SystemRoot + '\Conn3x-secpol-' + [guid]::NewGuid().ToString('N')
$sec = [Security.AccessControl.DirectorySecurity]::new()
$sec.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
$null = [IO.Directory]::CreateDirectory($dir, $sec)
try {
  [IO.File]::WriteAllBytes($dir + '\policy.inf', [Convert]::FromBase64String([string]$A.inf))
  $out = secedit.exe /configure /db ($dir + '\policy.sdb') /cfg ($dir + '\policy.inf') /areas SECURITYPOLICY /log ($dir + '\policy.log') /quiet
  if ($LASTEXITCODE -ne 0) { throw ('secedit /configure exited with ' + $LASTEXITCODE + ': ' + ($out -join ' ')) }
} finally {
  [IO.Directory]::Delete($dir, $true)
}
