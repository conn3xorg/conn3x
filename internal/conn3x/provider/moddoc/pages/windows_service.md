Use `windows_service` to say how an existing service starts and whether it's running. Conn3x doesn't create services here: install the program that brings the service, with [`windows_feature`](windows_feature.md) or [`windows_package`](windows_package.md), in an earlier step.

## Example usage

```hcl
step "web_running" {
  windows_service {
    name       = "W3SVC"
    start_mode = "auto"
    state      = "running"
  }
}
```

```hcl
step "no_print_spooler" {
  windows_service {
    name       = "Spooler"
    start_mode = "disabled"
    state      = "stopped"
  }
}
```

Install IIS, then keep its service running and starting at boot. Steps run in the order they're written, so the feature is in place before the service step looks for `W3SVC`:

```hcl
step "iis" {
  windows_feature {
    name = "Web-Server"
  }
}

step "iis_running" {
  windows_service {
    name       = "W3SVC"
    start_mode = "auto"
    state      = "running"
  }
}
```

Start SQL Server a little after boot, and leave whether it's running now as it is:

```hcl
step "sql_delayed" {
  windows_service {
    name       = "MSSQLSERVER"
    start_mode = "delayed"
  }
}
```
<!-- reference -->
## How it works

**Names.** Use the service's name, not its display name, which changes with the display language: `W3SVC`, not "World Wide Web Publishing Service". `Get-Service` on the host lists both. A name is letters, digits, spaces and `_ . $ @ -`, up to 256 characters, which keeps it out of PowerShell wildcards and `sc.exe`'s arguments.

**Settings.** `start_mode` is `"auto"`, `"delayed"` (automatic, delayed start), `"manual"` or `"disabled"`. `state` is `"running"` or `"stopped"`. Set at least one; whichever you leave unset, Conn3x leaves as it is. `start_mode = "disabled"` with `state = "running"` is refused by `conn3x validate`, since a disabled service can't run.

**Reading.** On every plan, Conn3x reads the service's start type and status with `Get-Service`, and the `DelayedAutostart` value under `HKLM\SYSTEM\CurrentControlSet\Services\<name>` to tell `"delayed"` from `"auto"`. `in_sync` is true when each setting you gave matches. A service that's starting or stopping when the plan reads it doesn't match yet. A service that has gone, say because its program was uninstalled, puts the step out of sync rather than failing the plan; the apply then says so. `"auto"` and `"delayed"` are different settings, so a service set to a delayed start by hand is drift for a step that says `"auto"`.

**Applying.** Conn3x sets the start mode with `sc.exe config`, since the `Set-Service` it runs can't set a delayed start, then runs `Start-Service` or `Stop-Service`. Then it reads the service again. Steps for services on one host run one at a time, as one service can depend on another starting. A step whose service already matches changes nothing and runs nothing.

**Drift.** Someone who sets Spooler back to automatic and starts it by hand shows up in `conn3x drift`, and the next apply puts it back. The runner tests on Windows Server 2022 and 2025 do exactly that, then check the plan after is empty.

## Errors

- `no service named W3SVC on this host`: at apply, the service still isn't there. Install what brings it in an earlier step.
- `W3SVC doesn't match what was set; it may have stopped again right after starting`: the service started, then stopped by itself.
- Stopping a service that others depend on fails with Windows' message. Stop those first, with steps of their own.
- `sc.exe exited with <code>: <output>`: Windows refused the start mode; its own message follows.

Be careful with `sshd`. Stopping or disabling it cuts Conn3x off from the host.

## Removal

Deleting a `windows_service` step leaves the service as it is.

## From Ansible

`conn3x convert ansible` turns `ansible.windows.win_service` tasks into `windows_service` steps, with `start_mode` as it is and `state: started` as `state = "running"`. A task with another `state`, such as `restarted`, `paused` or `absent`, or a `start_mode` outside the four above, stays a TODO with the reason, and so does a task that sets neither.
