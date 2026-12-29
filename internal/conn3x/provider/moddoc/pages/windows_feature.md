Use `windows_feature` to install or remove a Windows Server role or feature. It never reboots a host. When Windows wants one, `reboot_required` says so, and a [`windows_reboot`](windows_reboot.md) step does it, so the reboot shows in the plan.

## Example usage

```hcl
step "iis" {
  windows_feature {
    name                     = "Web-Server"
    include_management_tools = true
  }
}
```

```hcl
step "restart_if_needed" {
  windows_reboot {
    only_if_pending = true
  }
}
```

```hcl
step "no_smb1" {
  windows_feature {
    name  = "FS-SMB1"
    state = "absent"
  }
}
```

A file server: the role with every role service under it, a feature with no tools, and one reboot at the end for whichever of them asked for it:

```hcl
step "file_server" {
  windows_feature {
    name                 = "File-Services"
    include_sub_features = true
  }
}

step "telnet_client" {
  windows_feature {
    name = "Telnet-Client"
  }
}

step "reboot_once" {
  windows_reboot {
    only_if_pending = true
  }
}
```

A role that takes a long time to install, with more time to do it:

```hcl
step "ad_tools" {
  windows_feature {
    name                     = "AD-Domain-Services"
    include_management_tools = true
    timeout                  = "45m"
  }
}
```
<!-- reference -->
## How it works

**Names.** `name` is the feature's short name, as `Get-WindowsFeature` lists it in its Name column, such as `Web-Server` or `FS-SMB1`, not its display name. It's letters, digits and hyphens, starting with a letter or digit, up to 128 characters, so a wildcard such as `Web-*` is refused before anything reaches the host.

**Reading.** On every plan, Conn3x runs `Get-WindowsFeature` from the ServerManager module. With `state = "present"`, the default, the step is in sync when the feature is installed, or `InstallPending`, waiting for a reboot. With `include_sub_features` or `include_management_tools`, Conn3x also asks Windows what an install would add, with `Install-WindowsFeature -WhatIf`, which changes nothing; anything it lists puts the step out of sync. With `state = "absent"`, the step is in sync when the feature is `Available`, `Removed` or `UninstallPending`. The runner tests check that a plain read leaves the host as it was.

**Applying.** Conn3x runs `Install-WindowsFeature`, with `-IncludeAllSubFeature` and `-IncludeManagementTools` when you set them, or `Uninstall-WindowsFeature` for `state = "absent"`. It never passes `-Restart`. It reads the feature again afterwards and fails the step if it doesn't match. `reboot_required` records whether Windows said it wants a restart, and is true for a feature that was already pending.

Features install one at a time per host, since Windows servicing takes one change at a time. An install can take several minutes, and `timeout` defaults to `"30m"`.

**Removing a feature.** `state = "absent"` runs `Uninstall-WindowsFeature` without `-Remove`, so the feature's files stay on disk and it shows as `Available`. A feature whose files are gone, which shows as `Removed`, counts as absent too. `include_sub_features` and `include_management_tools` don't apply to a removal.

**Windows Server only.** Windows client has no such feature list. For a Windows optional feature as DISM names it, such as `TelnetClient`, use [`windows_optional_feature`](windows_optional_feature.md).

**The first plan after a big apply can be slow.** For ten minutes or so after a host's last reboot, a domain join or a promotion, Windows servicing is busy, and a feature read that normally takes a second can take a minute or more. On twenty Windows Server 2025 hosts, one plan straight after a 400-step apply spent 24 minutes of read time on features; the same plan run again straight after spent 5, with no apply in between. It's the host, not the read: wait a few minutes and plan again.

## Errors

- `Windows has no feature named Web-Sever here`: the name is wrong. Conn3x stops before changing anything.
- `feature "Web-*" is not a feature name, such as Web-Server`: `conn3x validate` refuses it.
- `changing feature Web-Server failed with <exit code>`: `Install-WindowsFeature` or `Uninstall-WindowsFeature` reported failure.
- `Web-Server doesn't match what was asked after the change`: Windows said the change worked, but the read after it disagrees.

## Removal

Deleting a `windows_feature` step leaves the feature as it is. Use `state = "absent"` to remove one.

## From Ansible

`conn3x convert ansible` turns `ansible.windows.win_feature` tasks into `windows_feature` steps, with `state: absent` and the two `include_` options carried over. A task with `restart: true` also gets a `windows_reboot` step with `only_if_pending = true` after it, since Conn3x steps never reboot by themselves. A task that lists several features in `name` stays a TODO: give each one a task or step.
