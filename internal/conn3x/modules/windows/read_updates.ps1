param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# What Windows Update would install for these categories and lists. Searching
# works from an SSH login; downloading and installing don't (apply_updates.ps1).
$session = New-Object -ComObject Microsoft.Update.Session
$found = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'").Updates
# A failed read would be $null, which looks like no updates at all.
if ($null -eq $found) { throw "Windows Update's search returned no list of updates" }
$out = @()
foreach ($u in $found) {
  # PowerShell reads a COM property whose getter fails as $null, and an
  # update with no KBs would pass reject, so a missing list stops here.
  if ($null -eq $u.KBArticleIDs -or $null -eq $u.Categories) { throw "Windows Update didn't return the KBs and categories of $($u.Title)" }
  $kbs = @($u.KBArticleIDs | ForEach-Object { 'KB' + $_ })
  $cats = @($u.Categories | ForEach-Object { [string]$_.CategoryID })
  if (-not ($cats | Where-Object { $A.categories -contains $_ })) { continue }
  if (@($A.accept).Count -and -not ($kbs | Where-Object { $A.accept -contains $_ })) { continue }
  if ($kbs | Where-Object { $A.reject -contains $_ }) { continue }
  $name = $kbs -join ','
  if ($name) { $name += ' ' }
  $out += $name + $u.Title
}
@{ pending = $out }
