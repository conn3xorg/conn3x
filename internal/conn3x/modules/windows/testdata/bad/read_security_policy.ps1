# expect: read_security_policy.ps1 must match the copy pinned in ps-rules.ps1
param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# No cmdlet reads the security policy, so secedit exports it to a file. The
# file goes in a new folder under the Windows folder, where only
# administrators can make one, created with a DACL for SYSTEM and
# Administrators alone, so no other user can read it or swap it, and the
# folder is deleted however the export ends. scripts/ps-rules.ps1 pins this
# whole script: any change to it there or here fails the rules.
$dir = $env:SystemRoot + '\Conn3x-secpol-' + [guid]::NewGuid().ToString('N')
$sec = [Security.AccessControl.DirectorySecurity]::new()
$sec.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
$null = [IO.Directory]::CreateDirectory($dir, $sec)
try {
  $out = secedit.exe /configure /db ($dir + '\policy.sdb') /cfg ($dir + '\policy.inf') /areas SECURITYPOLICY /log ($dir + '\policy.log') /quiet
  if ($LASTEXITCODE -ne 0) { throw ('secedit /export exited with ' + $LASTEXITCODE + ': ' + ($out -join ' ')) }
  [Convert]::ToBase64String([IO.File]::ReadAllBytes($dir + '\policy.inf'))
} finally {
  [IO.Directory]::Delete($dir, $true)
}
