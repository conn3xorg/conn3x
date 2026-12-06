param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#include auditwrite
# By GUID, with the whole setting: Go merges what the step leaves unset from
# what the host has.
[Conn3xAuditWrite]::Set([string]$A.guid, [uint32]$A.flags)
