**Experimental.** New, and tested on GitHub's Windows Server 2022 and 2025 runners, not yet on a real server. See [Windows readiness](https://github.com/conn3xorg/conn3x/blob/main/docs/windows-readiness.md).

Use `windows_pagefile` to give a drive a page file of a fixed size, or a system-managed one, in place of the size Windows picks for itself. SQL Server and other memory-heavy builds do this, often on a data disk that [`windows_volume`](/modules/windows_volume) made. Use one step per drive.

## Example usage

A fixed size on D:, in MB:

```hcl
step "pagefile" {
  windows_pagefile {
    drive        = "D"
    initial_size = 4096
    maximum_size = 8192
  }
}
```

Move it: a system-managed page file on D:, and the page files on every other drive deleted, C: included:

```hcl
step "pagefile_on_d" {
  windows_pagefile {
    drive          = "D"
    system_managed = true
    remove_others  = true
  }
}
```

Give the page files back to Windows:

```hcl
step "pagefile_automatic" {
  windows_pagefile {
    automatic_managed = true
  }
}
```

The new settings take effect at the next restart, which the step never does. Restart with a `windows_reboot` step after it, triggered by the same values:

```hcl
step "pagefile_restart" {
  windows_reboot {
    triggers = { pagefile = "D 4096 8192" }
  }
}
```
<!-- reference -->
## How it works

**Reading.** Each plan reads three things with `Get-CimInstance`, and changes nothing: `AutomaticManagedPagefile` from `Win32_ComputerSystem`, every `Win32_PageFileSetting` with its name and sizes, and the drive's `DriveType` from `Win32_LogicalDisk`. `in_sync` is true when automatic management is off, the drive has a page file setting with the step's sizes, and, with `remove_others`, no other drive has one.

**Sizes.** `initial_size` and `maximum_size` are in MB. Set both, with `maximum_size` at least `initial_size`, or set `system_managed = true`, which Windows stores as 0 and 0.

**Automatic management.** A step with a `drive` turns Windows' automatic page file management off, since the step sets the size itself. So `automatic_managed` can be left unset or set to `false` with a drive, and `true` is refused. A step with no `drive` and `automatic_managed = true` turns Windows' management back on; it changes no page file setting.

**Applying.** Conn3x checks the drive is still a fixed disk, then writes through CIM, in this order: `Set-CimInstance` on `Win32_ComputerSystem` for automatic management, `New-CimInstance` then `Set-CimInstance` on `Win32_PageFileSetting` to create `D:\pagefile.sys` or change its sizes, and last `Remove-CimInstance` for each page file `remove_others` deletes. So if a write fails partway, the drive's own page file is already in place before any other is deleted. Then it reads everything back, and fails if the settings aren't what the step describes.

**Restarting.** Windows uses the new settings from the next restart. The step never restarts the host. `restart_needed` turns true when the step changes anything, and stays true until its next change; it doesn't see a restart. Add a [`windows_reboot`](/modules/windows_reboot) step after it, with `triggers` that change when the page file settings do.

**What it refuses.** The step stops before changing anything when `drive` doesn't exist on the host, or isn't a fixed disk (`DriveType` 3): a removable drive, a network drive, a CD or DVD drive, or a RAM disk.

**remove_others.** Off by default. With `remove_others = true`, apply deletes the page file setting on every drive other than `drive`. Each plan that would delete some prints a warning naming them, such as `apply deletes the page file settings C:\pagefile.sys`. Check what else on the host expects a page file on C: before you delete it.

**Import.** With `import = true`, a step adopts the page file settings it names. A host always has them, so different settings import and plan an update.

## Removal

Deleting a `windows_pagefile` step leaves the page files as they are. There's no `on_remove`: there's no one setting that's right to go back to on every host.

## From Ansible

`conn3x convert ansible` turns `community.windows.win_pagefile` tasks into `windows_pagefile` steps:

- `state: present` with `drive`, and `initial_size` and `maximum_size` or `system_managed: true`, becomes a step for that drive. As in Ansible, the sizes are ignored when `system_managed` is true.
- `automatic: false` becomes `automatic_managed = false`. `automatic: true` with a drive stays for review, since the step needs automatic management off for a drive. With no drive and the default `state: query`, `automatic` becomes a step with `automatic_managed` alone, as Ansible applies it in any state.
- `remove_all: true` becomes `remove_others = true`. Ansible deletes every page file setting, then creates the drive's, so the end state is the same. Without a drive, it stays for review.
- `override` deletes the drive's page file before creating it again; the step changes the sizes in place, so the default `override: true` needs nothing. `override: false` gets a TODO: Ansible then keeps a system-managed page file's size, and the step sets it.
- `test_path` is dropped: the step always checks the drive is there and is a fixed disk.
- `state: absent` and a task that only queries stay for review.

When writing the sizes through CIM fails, Ansible writes them to the `PagingFiles` registry value instead. The step doesn't: it fails and says why.
