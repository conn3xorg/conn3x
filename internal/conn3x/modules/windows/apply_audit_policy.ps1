param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# By GUID, which every language takes, and only what the step sets.
$set = @('/set', "/subcategory:$($A.guid)")
if ($A.success) { $set += "/success:$($A.success)" }
if ($A.failure) { $set += "/failure:$($A.failure)" }
$out = & auditpol.exe @set 2>&1
if ($LASTEXITCODE -ne 0) { throw "auditpol exited $($LASTEXITCODE): $(@($out | ForEach-Object { [string]$_ }) -join ' ')" }
