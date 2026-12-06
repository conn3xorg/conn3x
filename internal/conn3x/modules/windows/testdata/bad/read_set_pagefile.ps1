# expect: Set-CimInstance isn't on the list of read commands
param($A)
# A read may list page files, never resize one.
Get-CimInstance Win32_PageFileSetting | Set-CimInstance -Property @{ InitialSize = 1; MaximumSize = 1 }
