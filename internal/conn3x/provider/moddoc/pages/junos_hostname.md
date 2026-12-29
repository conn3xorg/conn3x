**Experimental.** Network devices are new, and this module may change between releases. It's tested against vJunos-switch 26.2R1.7 on a lab VM, not yet in CI.

Use `junos_hostname` to name a Juniper Junos device. The change goes in like every Junos step does: a dry run first, then `commit confirmed`, then a confirm over a new login, once per device per circuit. See [`junos_config`](/modules/junos_config).

Junos keeps the name as one statement, `system host-name`. In `show configuration | display set` it reads `set system host-name sw1`, and that statement is all this step owns. A Junos commit persists on its own, so there's no separate save.

## Example usage

```hcl
step "name" {
  junos_hostname {
    name = each.key
  }
}
```

A whole circuit for two access switches. Conn3x refuses `root` on a Junos step, since root's login starts in a shell, so the circuit logs in as a `super-user` account:

```hcl
circuit "access" {
  hosts = { "sw1.lab" = "10.0.1.11", "sw2.lab" = "10.0.1.12" }

  ssh {
    user             = "ops"
    private_key_file = "~/.ssh/id_ed25519"
  }

  step "name" {
    junos_hostname {
      name = each.key
    }
  }
}
```
<!-- reference -->
## How it works

**Reading.** On every refresh, Conn3x reads `show configuration | display set` and looks for `set system host-name <name>`. `in_sync` is true only when that exact statement is there. If a `commit confirmed` is still waiting for its confirm, the step counts as out of sync, with a warning, because the name it set may yet roll back.

**Planning.** A missing or different name plans an in-place update. Changing `name` is an update too, never a replacement.

**Applying.** When the device has another name, the step sends two statements, `delete system host-name` and then `set system host-name <name>`; with no name set, only the `set`. Those join the rest of the circuit's Junos lines for that device, go through `commit check` in `configure private`, and are made live by the circuit's single `commit confirmed`. A name that already matches sends nothing.

**Drift.** A rename by hand shows as out of sync on the next plan, and the next apply sets the name back.

## Names

`name` must be 1 to 64 characters of letters, digits, hyphens and dots, starting and ending with a letter or digit, so Junos takes it without quotes. Conn3x checks it at `conn3x validate`. A name it refuses fails with:

```text
hostname "sw 1" must be letters, digits, hyphens and dots, starting and ending with a letter or digit, at most 64 characters
```

## Common errors

- **Logging in as `root`.** Refused at `conn3x validate`, before Conn3x connects: root's login starts in a shell, not the Junos CLI. Log in as a user of class `super-user`, such as `set system login user ops class super-user`.
- **`become` or `become_password_file` in the `ssh` block.** Refused at validate: "Junos has no sudo. Log in as a user of class super-user, and remove become from this ssh block."
- **A commit is already waiting.** If an earlier `commit confirmed` hasn't been confirmed, most likely from an apply that lost its session, the apply stops before it sends anything and says so. Apply again once it has rolled back.
- **`confirm_after` out of range.** It must be at least `5s` and under `4m`, so the confirm lands before the five-minute rollback.

## Removal

A `junos_hostname` step has no `on_remove`. When you delete it, Conn3x stops tracking the name and leaves the device as it is.

## From Ansible

`conn3x convert ansible` turns `junipernetworks.junos.junos_hostname` tasks into `junos_hostname` steps, with `config.hostname` as `name`. `state: merged` and `replaced` convert; `deleted`, `overridden`, `gathered`, `rendered` and `parsed` stay TODOs. So does a name the step would refuse, with the step's own message, so it shows in the convert output instead of failing `conn3x validate` later.
