# expect: may run auditpol.exe only with /get
param($A)
& auditpol.exe /set "/subcategory:$($A.guid)" /failure:disable
