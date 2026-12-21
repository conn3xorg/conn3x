Use `windows_reboot` when a change needs a restart before the next step can run. No other Windows module reboots a host by itself, so reboots always show in the plan.

## Example usage

Reboot whenever a value changes:

```hcl
step "restart" {
  windows_reboot {
    triggers = { feature = "web-server" }
    timeout  = "15m"
  }
}
```

Reboot only when Windows is waiting for one:

```hcl
step "restart_if_needed" {
  windows_reboot {
    only_if_pending = true
  }
}
```
<!-- reference -->
## How it works

**Rebooting.** Conn3x reads the boot ID from the registry, runs `shutdown.exe /r /t 5`, reconnects, and finishes once the boot ID has changed. It fails if that takes longer than `timeout`, which defaults to `"10m"`. A plain reboot comes back in about 25 seconds, a domain controller in about 75.

**`only_if_pending`.** A refresh checks the markers Windows leaves when it wants a restart. If it finds one, the plan shows a reboot, so one that a failed run missed still happens. It checks the same sources as Ansible's `win_reboot_info`, plus one of Conn3x's own:

- Component Based Servicing: the `RebootPending` key.
- Windows Update: the `Auto Update\RebootRequired` key.
- Pending file renames: any value in `PendingFileRenameOperations`.
- A computer name that changes at the next boot.
- A pending domain join: a `JoinDomain` or `AvoidSpnSet` value under the Netlogon service key.
- Server Manager: `RestartRequired` set in `ServerComponentCache`.
- A package that [`windows_package`](windows_package.md) installed and that asked for a reboot.

Any pending file rename counts, as it does in Ansible. So an uninstaller that deletes its own temporary copy at boot, as 7-Zip's does, or an antivirus update will trigger a reboot.

While Windows servicing is still running, Conn3x waits up to three minutes for it to settle before it counts the servicing key, since servicing often sets and clears it on its own.

**Other circuits wait.** Circuits run side by side, and a reboot would cut a session another circuit has open on the same host. So while a `windows_reboot` runs, from the moment it starts to the moment the host is back, no other Windows step reaches that host in the same run; they wait their turn, and the reboot waits for any already running. Hosts are told apart by address and port, so the same host reached by two different names isn't covered.

**Up is not ready.** sshd answers before everything else has started. Follow a reboot with [`windows_wait_for`](windows_wait_for.md) on whatever the next step needs.

## Removal

Deleting a `windows_reboot` step does nothing on the host.
