Use `service_action` to restart, reload, start or stop a systemd unit at a set point in a circuit, whenever something it reads changes. A [handler](/concepts#handlers) does the same after all of a circuit's steps, or at a `flush` written between them; a `service_action` step does it where it's written, so the steps after it find the unit running with the new settings.

## Example usage

Restart MySQL when its configuration changes, before the steps after it log in:

```hcl
step "config" {
  file {
    path    = "/etc/mysql/conf.d/conn3x.cnf"
    content = "[mysqld]\nbind-address = 127.0.0.1\n"
  }
}

step "restart" {
  service_action {
    name     = "mysql"
    triggers = { config = conn3x_file.docs__config[each.key].revision }
  }
}
```

The address is the step's resource address, `conn3x_file.CIRCUIT__STEP`, here in a circuit named `docs`.

Reload rather than restart:

```hcl
step "site" {
  file {
    path    = "/etc/nginx/conf.d/site.conf"
    content = "server { listen 8080; }\n"
  }
}

step "reload_nginx" {
  service_action {
    name     = "nginx"
    action   = "reload"
    triggers = { site = conn3x_file.docs__site[each.key].revision }
  }
}
```

Have systemd reread a drop-in that the unit picks up at its next start, without restarting anything:

```hcl
step "limits" {
  file {
    path    = "/etc/systemd/system/backup.service.d/limits.conf"
    content = "[Service]\nMemoryMax=512M\n"
  }
}

step "reread" {
  service_action {
    action   = "daemon-reload"
    triggers = { limits = conn3x_file.docs__limits[each.key].revision }
  }
}
```
Run a oneshot unit whenever its script changes, and fail the apply if the run fails:

```hcl
step "script" {
  file {
    path    = "/usr/local/bin/backup.sh"
    mode    = "0755"
    content = "#!/bin/sh\nrestic backup /srv\n"
  }
}

step "backup_now" {
  service_action {
    name     = "backup"
    action   = "start"
    triggers = { script = conn3x_file.docs__script[each.key].revision }
  }
}
```

Stop a service before a migration that needs it down, whenever its version changes:

```hcl
step "stop_for_migration" {
  service_action {
    name     = "app"
    action   = "stop"
    triggers = { version = "2.4.1" }
  }
}

step "migrate" {
  command {
    command  = "/opt/app/bin/app migrate"
    triggers = { stopped = conn3x_service_action.docs__stop_for_migration[each.key].revision }
  }
}
```

<!-- reference -->
## How it works

**When it runs.** The step runs its action when it's created, and again whenever `triggers` changes, which replaces it. A plan that changes nothing else leaves it alone. Refresh never finds drift: an action leaves nothing on the host to compare.

**Handlers and removal.** A [handler](/concepts#handlers) runs when a step that notifies it changes the host, and removing part of a step counts only when the removal does. A handler you add to a circuit that's already applied, or a `notify` you add to one, runs nothing until a notifier changes, as in Ansible, though the plan shows it created. A notifier that's new in the same apply counts as a change, even where the host already matched it, so a circuit's first apply runs its handlers. If an apply fails before a new handler's turn, it waits for the next change too. A `service_action` step isn't a handler: it runs when it's created. A handler isn't replaced when it runs: the plan shows it updated in place whenever what it watches changes, and the apply acts only if a notifier changed the host. State keeps what it last acted for until it succeeds, so one that fails, or that a failed handler before it stopped, acts on the next apply. `-replace` on a handler's address acts once. If an item leaves a looping step's `for_each`, or a step's `when` turns false on a host, the handler runs for an `on_remove = "delete"` step, which removes something, and not for a `"forget"` one, which leaves the host as it was. A handler with a [`command` block](/modules/command#how-it-works) instead of a `service` block runs a command, such as `exportfs -ra`, by the same rules. Handlers run in the order they're written, each after the one before it on the same host, so one that fails stops the ones after it there. A reload, or `try-reload`, written after a restart of the same unit doesn't run where that restart runs in the same flush, or both at the end: the restart already loaded everything, and a reload right behind it can kill a service whose `ExecReload` sends `SIGHUP` before it's ready for one. A reload written before the restart still runs. A `flush "name" {}` between steps runs the handlers notified above it there, as Ansible's `meta: flush_handlers` does, and the steps below wait for it; a notify below runs the handler again at the next flush or at the end. Its run is a resource of its own, `CIRCUIT__NAME__FLUSH`, under the same rules. If it fails, the steps below the flush don't run on that host.

**Reading the plan.** A handler's update says in `runs` whether the apply acts. `runs = false -> true` means it will: a step it watches changed in an earlier apply that failed before the handler succeeded, or an `on_remove = "delete"` item left. `runs = false -> (known after apply)` means a step it watches has a change planned, and the apply acts if that change touches the host. An update with no `runs` line only records what the handler watches, such as a `"forget"` item leaving or a notifier moving behind a flush, and acts on nothing. A reload after a restart of its unit shows `runs = (known after apply)` until the restart's `runs` is known, and `false` where the restart runs. A new handler, or a new run at a flush, always shows `runs = (known after apply)`: the apply decides it, as above. After an apply, `runs` says whether that apply acted. The next plan reads it as `false`, so a refresh-only plan doesn't count it as drift.

**Applying.** `action = "restart"`, the default, runs `systemctl restart`. `"start"` runs `systemctl start`, which leaves a running service alone. A oneshot unit runs every time, and the step waits until it finishes and fails if it fails: the way to run a scan or a converge whenever its script changes. One that `RemainAfterExit=yes` keeps active after its last run is restarted instead, since `systemctl start` would do nothing to it. `"stop"` runs `systemctl stop`, for a service that has to be down while a later step works on its data, such as a database migration; a unit that isn't installed yet is left alone. `"reload"` runs `systemctl reload`, and starts the unit instead when it isn't running, since a reload asks for the new configuration to be in use. `"try-restart"` and `"try-reload"` act only on a unit that's running, and leave a stopped one, or one that isn't installed, alone: they run `systemctl try-restart` and `systemctl try-reload-or-restart`, which restarts a unit that can't reload. If the unit file changed since systemd last loaded it, Conn3x runs `systemctl daemon-reload` first. `"daemon-reload"` runs only that, with no `name`, for a unit file or drop-in a unit picks up at its next start. `reset_failed = true`, with `"restart"` or `"start"`, runs `systemctl reset-failed` first. Use it for a unit whose start limit a few applies in a row can reach, which systemd then refuses with "start request repeated too quickly". `serial = true` acts on one host at a time.

**When systemd re-executes.** An upgrade of libc6 or systemd makes systemd re-execute itself, and while it does, `systemctl` can't reach it for a moment. A `service_action` step tries again for up to 30 seconds when that happens. A `start` of a oneshot unit that systemd had already finished when the connection dropped runs it once more, so keep what it runs safe to repeat. A `command` step that runs `systemctl restart` fails instead, which is why [`conn3x lint`](/reference/cli/lint) warns about one (C3X103).

**Names.** A `name` without a dot gets `.service` added, so `"mysql"` means `mysql.service`.

## Removal

When you delete a `service_action` step, Conn3x stops tracking it. Nothing runs on the host.

## From a command step

A step such as

```hcl
step "config" {
  file {
    path    = "/etc/mysql/conf.d/conn3x.cnf"
    content = "[mysqld]\n"
  }
}

step "restart" {
  command {
    command  = "systemctl daemon-reload && systemctl restart mysql"
    triggers = { config = conn3x_file.docs__config[each.key].revision }
  }
}
```

becomes a `service_action` step with the same `triggers`. The `daemon-reload` isn't needed: Conn3x runs it when the unit file changed.
