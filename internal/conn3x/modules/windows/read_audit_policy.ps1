param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# auditpol's CSV, whole: the Go side finds the row by its GUID, since the
# header and the setting are in the host's language.
$out = & auditpol.exe /get "/subcategory:$($A.subcategory)" /r 2>&1
@{ code = $LASTEXITCODE; text = (@($out | ForEach-Object { [string]$_ }) -join "`n") }
