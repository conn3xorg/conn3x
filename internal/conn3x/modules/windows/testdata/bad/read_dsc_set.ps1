# expect: a read script may run Invoke-DscResource only with -Method Get or -Method Test
param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# A read may test a DSC resource, never set it.
$p = @{ Name = $A.name; Value = $A.value }
$null = Invoke-DscResource -Name Environment -ModuleName PSDesiredStateConfiguration -Method Test -Property $p
Invoke-DscResource -Name Environment -ModuleName PSDesiredStateConfiguration -Method Set -Property $p
