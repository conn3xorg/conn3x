**Experimental.** New, and tested on GitHub's Windows Server 2022 and 2025 runners for reading and refusing, not yet for an install on a real server. See [Windows readiness](https://github.com/conn3xorg/conn3x/blob/main/docs/windows-readiness.md).

Use `windows_hotfix` to install a Windows update from an `.msu` file, such as one from the [Microsoft Update Catalog](https://www.catalog.update.microsoft.com), on a server that can't reach Windows Update or WSUS. For what Windows Update offers, use [`windows_update`](/modules/windows_update). Nothing installs unless the file matches the SHA-256 you give, and Conn3x never reboots on its own: when the update asks for a reboot, a `windows_reboot` step with `only_if_pending` does it.

## Example usage

```hcl
step "kb5034439" {
  windows_hotfix {
    kb     = "KB5034439"
    source = "C:\\Updates\\windows10.0-kb5034439-x64.msu"
    sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  }
}

step "reboot_if_needed" {
  windows_reboot {
    only_if_pending = true
  }
}
```

```hcl
step "no_kb5034439" {
  windows_hotfix {
    kb    = "KB5034439"
    state = "absent"
  }
}
```
<!-- reference -->
## How it works

**Installed or not.** Every plan asks Windows two ways: the hotfix list that `Get-HotFix` reads (`Win32_QuickFixEngineering`), and DISM's package list, for updates that don't show there. A KB is found only as itself, so `KB123456` never matches `KB1234567`. A cumulative update has no KB in its DISM name: it installs as `Package_for_RollupFix~...`, and until the reboot it may not be in the hotfix list either. So the install remembers, in `packages`, the DISM packages the `.msu` carried that weren't installed before it (or, if they were all waiting for a reboot from an earlier try whose result was lost, those), never a servicing stack's, which Windows makes permanent, and the update counts as installed while every one of them is. A DISM package waiting for a reboot counts as installed. Changing `source`, `url` or `sha256` alone doesn't reinstall.

**Checking the file.** The `.msu` is downloaded or copied, and its SHA-256 checked, exactly as [`windows_package`](/modules/windows_package) does, into a new folder of its own that only SYSTEM and Administrators can write to. A file that doesn't match is deleted and nothing is expanded or installed.

**Installing.** The Windows Update Standalone Installer (`wusa.exe`) fails in a remote session such as SSH, and DISM takes an `.msu` on a running Windows only from Windows 11, version 21H2, so Conn3x does what Ansible's `win_hotfix` did: it expands the `.msu` and gives the updates inside to DISM. An `.msu` holds Windows Update metadata, one `.cab` file per update, an `.xml` file that describes the package, and a properties file ([KB934307](https://support.microsoft.com/help/934307)). Conn3x, in order:
- reads the names of the files the `.msu` holds from the cabinet's own directory, and refuses the `.msu` if any isn't a plain file name, or is a device name such as `CON` or `COM1`, or if it's one of a set of cabinets, before anything is expanded;
- expands it with `expand.exe -F:*` into its folder, and refuses anything there the `.msu` didn't list;
- reads the KB number from the properties file, and refuses an `.msu` for another KB than `kb`;
- installs the `.cab` files the `.xml` names, in the order it names them, skipping `WSUSSCAN.cab`, the metadata. Each has to be a plain `.cab` name the `.msu` held, so no other file can be installed. The `.xml` gives only the list and the order: for a cumulative update its identity is a placeholder, `Multiple_Packages`. So each `.cab` has to hold exactly one `update.mum`, at its top, with no name in it that climbs out with a `..` or `.` part, a drive or a leading slash (two dots inside a name, as Windows shortens long ones, are fine), which `expand.exe` takes out into a new folder of its own, and its identity, read with DTDs prohibited, is the name DISM lists the package under once it's in. They go to DISM in one `dism.exe /Online /Add-Package /NoRestart` command, since DISM installs packages in the order it's given them and takes dependent ones best together ([DISM package servicing](https://learn.microsoft.com/windows-hardware/manufacture/desktop/dism-operating-system-package-servicing-command-line-options), [Add updates to a Windows image](https://learn.microsoft.com/windows-hardware/manufacture/desktop/servicing-the-image-with-windows-updates-sxs)).

`expand.exe` and `dism.exe` run without a shell, in a job object, as `windows_package`'s installers do, and stop at the step's `timeout`, less a margin. Since February 2021 a cumulative update carries its servicing stack update inside it ([Servicing stack updates](https://learn.microsoft.com/windows/deployment/update/servicing-stack-updates)).

**Checking the install.** After DISM, every package the `.msu` carried, but for a permanent servicing stack, has to be listed as installed, or waiting for the reboot. One that isn't, in an `.msu` of several, fails the step, naming it.

**Reboots.** DISM runs with `/NoRestart`. Exit code 3010 sets `reboot_required`, and records the need in the registry key `windows_reboot` with `only_if_pending` checks, as `windows_package` does. An update that doesn't apply to the host (DISM's `0x800F081E`) fails the step, saying so.

**Windows Server 2025.** Its cumulative and checkpoint updates come as WIM-format `.msu` files, which start `MSWIM` rather than being cabinets. Those aren't supported yet: the step refuses them, saying so, before anything is expanded. Use [`windows_update`](/modules/windows_update) for them for now.

## Removal

Deleting a `windows_hotfix` step leaves the update installed. To remove it, set `state = "absent"`: Conn3x removes the DISM packages named for the KB, and those in `packages` that are still in, even if only some are, with `dism.exe /Online /Remove-Package /NoRestart`. A cumulative update Conn3x didn't install is listed as `Package_for_RollupFix`, with no KB in its name and none in `packages`, so it can't be removed this way, and the step says so. A servicing stack that came with a cumulative update stays: Windows can't remove one. A removal that needs a reboot leaves the packages waiting to go (`UninstallPending`), and Windows' hotfix list keeps the KB until then. Conn3x counts that as removed, sets `reboot_required` and records the reboot, so a `windows_reboot` step with `only_if_pending` after it finishes the job, and the circuit carries on.

## What isn't tested yet

GitHub's runners test reading a KB, refusing a file with the wrong SHA-256, and refusing a file that isn't an `.msu`. An install and a removal need a host that's behind on updates and can reboot, which a runner isn't. `TestHotfixInstallOnEC2` in `test/windows` runs them on such a host, by hand.
