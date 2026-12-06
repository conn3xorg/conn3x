# expect: a read script may run secedit.exe only in read_security_policy.ps1
param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# The same export from a read script that isn't pinned.
$dir = $env:SystemRoot + '\Conn3x-secpol-' + [guid]::NewGuid().ToString('N')
$out = secedit.exe /export /cfg ($dir + '\policy.inf') /areas SECURITYPOLICY /quiet
