param([string]$In, [string]$Out)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# Runs as SYSTEM from a one-off scheduled task: Windows Update refuses to
# download or install for a remote login. Its values come in a file, and its
# result goes out in one, written whole.
$ErrorActionPreference = 'Stop'
# Set before the try, so a failure still reports what had changed by then.
$installed = @(); $failed = @(); $reboot = $false
try {
  $A = [IO.File]::ReadAllText($In) | ConvertFrom-Json
  $session = New-Object -ComObject Microsoft.Update.Session
  $session.ClientApplicationID = 'Conn3x'
  # Some updates only appear once others are in, such as Defender's platform
  # after its definitions, so search again until nothing new is left.
  for ($round = 0; $round -lt 3 -and -not $reboot; $round++) {
    $found = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'").Updates
    # A failed read would be $null, which looks like no updates at all.
    if ($null -eq $found) { throw "Windows Update's search returned no list of updates" }
    $want = New-Object -ComObject Microsoft.Update.UpdateColl
    $names = @()
    foreach ($u in $found) {
      # PowerShell reads a COM property whose getter fails as $null, and an
      # update with no KBs would pass reject, so a missing list stops here.
      if ($null -eq $u.KBArticleIDs -or $null -eq $u.Categories) { throw "Windows Update didn't return the KBs and categories of $($u.Title)" }
      $kbs = @($u.KBArticleIDs | ForEach-Object { 'KB' + $_ })
      $cats = @($u.Categories | ForEach-Object { [string]$_.CategoryID })
      if (-not ($cats | Where-Object { $A.categories -contains $_ })) { continue }
      if (@($A.accept).Count -and -not ($kbs | Where-Object { $A.accept -contains $_ })) { continue }
      if ($kbs | Where-Object { $A.reject -contains $_ }) { continue }
      $name = ((($kbs -join ',') + ' ' + $u.Title).Trim())
      if ($failed | Where-Object { $_.StartsWith($name) }) { continue }
      if (-not $u.EulaAccepted) { $u.AcceptEula() }
      [void]$want.Add($u)
      $names += $name
    }
    # $null would skip the break and the results, and say ok with empty lists.
    if ($null -eq $want.Count) { throw "Windows Update didn't say how many updates were picked" }
    if ($want.Count -eq 0) { break }
    $d = $session.CreateUpdateDownloader()
    $d.Updates = $want
    [void]$d.Download()
    $i = $session.CreateUpdateInstaller()
    $i.Updates = $want
    # Until Windows says otherwise, assume a reboot: a failure from here on
    # may follow changes that need one.
    $reboot = $true
    $res = $i.Install()
    # $names is built here alongside $want, so its count can't read as $null.
    for ($n = 0; $n -lt $names.Count; $n++) {
      # 2 succeeded, 3 succeeded with errors; 4 failed, 5 aborted.
      $code = $res.GetUpdateResult($n).ResultCode
      if ($code -eq 2 -or $code -eq 3) { $installed += $names[$n] } else { $failed += ($names[$n] + ' (result ' + $code + ')') }
    }
    # $null, from a failed read, would say no reboot is needed.
    if ($null -eq $res.RebootRequired) { throw "Windows Update didn't say whether a reboot is needed" }
    $reboot = [bool]$res.RebootRequired
  }
  $r = @{ ok = $true; installed = $installed; failed = $failed; reboot = $reboot }
} catch {
  $r = @{ ok = $false; error = $_.Exception.Message; installed = $installed; failed = $failed; reboot = $reboot }
}
[IO.File]::WriteAllText($Out + '.part', ($r | ConvertTo-Json -Depth 4 -Compress))
[IO.File]::Move($Out + '.part', $Out)
