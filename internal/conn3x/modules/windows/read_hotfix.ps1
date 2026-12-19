param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# The hotfix IDs Win32_QuickFixEngineering lists, which is what Get-HotFix
# reads, and the DISM packages whose names hold the KB's text, with their
# states. Go matches the KB exactly: KB123456 here also finds KB1234567. The
# KB was checked in Go as KB and 6 to 8 digits, so -like sees no wildcard.
@{
  hotfixes = @(Get-CimInstance -ClassName Win32_QuickFixEngineering | ForEach-Object { [string]$_.HotFixID })
  packages = @(Get-WindowsPackage -Online | Where-Object { $_.PackageName -like ('*' + $A.kb + '*') } | ForEach-Object { @{ name = [string]$_.PackageName; state = [string]$_.PackageState } })
}
