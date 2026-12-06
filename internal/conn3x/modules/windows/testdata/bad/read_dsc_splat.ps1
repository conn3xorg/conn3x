# expect: a read script may run Invoke-DscResource only with -Method Get or -Method Test
param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
# A splatted table could carry Method = 'Set' past the rule.
$dsc = @{ Name = 'Environment'; ModuleName = 'PSDesiredStateConfiguration'; Method = 'Set'; Property = @{ Name = $A.name } }
Invoke-DscResource @dsc
