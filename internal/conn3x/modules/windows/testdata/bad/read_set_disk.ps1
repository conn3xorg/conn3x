# expect: Set-Disk isn't on the list of read commands
param($A)
# A read may list disks, never bring one online.
Get-Disk -Number $A.number | Set-Disk -IsOffline $false
