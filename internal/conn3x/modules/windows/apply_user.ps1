param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# The password becomes a SecureString through .NET, never through a cmdlet:
# a logging policy can record a cmdlet's parameters, but shows a SecureString
# only by its type name.
$p = $null
if ($null -ne $A.password) { $p = [Net.NetworkCredential]::new('', [string]$A.password).SecurePassword }
$set = @{}
if ($null -ne $A.full_name) { $set.FullName = [string]$A.full_name }
if ($null -ne $A.description) { $set.Description = [string]$A.description }
if ($A.create) {
  if ($p) { $set.Password = $p } else { $set.NoPassword = $true }
  # Made disabled when asked, so it's never briefly enabled.
  if ($A.disabled) { $set.Disabled = $true }
  $u = New-LocalUser -Name $A.name @set
} else {
  $u = Get-LocalUser -Name $A.name
  # Checked here too, by SID: the provider can't always see the login's name.
  # Before any change, so a refusal leaves the account as it was. A new
  # account can't be the login.
  if (($A.disabled) -and $null -eq $u.SID) { throw "Couldn't read the SID of $($u.Name), so can't tell whether it's the user Conn3x logs in as" }
  if ($A.disabled -and $u.SID.Value -eq [Security.Principal.WindowsIdentity]::GetCurrent().get_User().get_Value()) { throw "$($u.Name) is the user Conn3x logs in as; disabling it would lock Conn3x out of the host" }
  if ($p) { $set.Password = $p }
  if ($set.Count) { Set-LocalUser -InputObject $u @set }
}
# After the password, so an account is never enabled before it has one.
if ($null -ne $A.disabled) {
  if ($A.disabled) {
    Disable-LocalUser -InputObject $u
  } else { Enable-LocalUser -InputObject $u }
}
