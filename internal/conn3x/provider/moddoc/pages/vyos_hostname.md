**Experimental.** Network devices are new, and this module may change between releases. It's tested against VyOS 2026.11.13-0016-rolling in a container on a lab VM, not yet in CI.

Use `vyos_hostname` to name a VyOS router. The change goes in like every VyOS step does: a dry run, `commit-confirm`, then a confirm and save over a new login, once per router per circuit. See [`vyos_config`](/modules/vyos_config).

VyOS holds the name as one statement, `system host-name`, which `show configuration commands` prints as `set system host-name r1`. This step owns that statement and nothing else. VyOS keeps nothing across a reboot that isn't saved, which is why the confirm login also runs `save`.

## Example usage

```hcl
step "name" {
  vyos_hostname {
    name = each.key
  }
}
```

A whole circuit for two edge routers. A VyOS login changes the configuration as its own user, so the `ssh` block has no `become`:

```hcl
circuit "edge" {
  hosts = { edge1 = "192.0.2.1", edge2 = "192.0.2.2" }

  ssh {
    user             = "vyos"
    private_key_file = "~/.ssh/id_ed25519"
  }

  step "name" {
    vyos_hostname {
      name = each.key
    }
  }
}
```
<!-- reference -->
## How it works

**Reading.** On every refresh, Conn3x reads `show configuration commands` and looks for `set system host-name <name>`. VyOS prints values in single quotes; Conn3x drops quotes a value doesn't need before it compares, so `'r1'` and `r1` match. `in_sync` is false while a `commit-confirm` is waiting for its confirm, with a warning, because the name may yet roll back.

**Planning.** A missing or different name plans an in-place update. Changing `name` is an update, never a replacement.

**Applying.** When the router has another name, the step sends `delete system host-name` and then `set system host-name <name>`; with none set, only the `set`. The lines go through a dry run in `configure` that ends with `exit discard`, then `commit-confirm 5`, then, after `confirm_after`, `confirm` and `save` over a new login. A name that already matches sends nothing.

**Drift.** A rename by hand shows as out of sync on the next plan, and the next apply sets the name back.

**Rollback is a reboot by default.** VyOS's default `commit-confirm` action, when a commit isn't confirmed, is to reboot the router. A refresh warns about this on every `vyos_hostname` step until the router has `set system config-management commit-confirm action reload`, which makes it reload the previous configuration instead. Set that once, by hand or with a [`vyos_config`](/modules/vyos_config) step.

## Names

`name` must be 1 to 63 characters of letters, digits and hyphens, starting and ending with a letter or digit. Unlike EOS and Junos, VyOS takes no dots, so `r1.example.com` is refused. Conn3x checks this at `conn3x validate`:

```text
hostname "r1.example.com" must be letters, digits and hyphens, starting and ending with a letter or digit, at most 63 characters
```

## Common errors

- **`become` in the `ssh` block.** Refused: "VyOS changes its configuration as its own user, in the vyattacfg group, not through sudo. Remove become from this ssh block."
- **A commit is already waiting.** If an earlier `commit-confirm` is still waiting, the apply stops and changes nothing: "a commit-confirm is waiting for its confirm on this router, most likely an earlier apply's that lost its session". Apply again once it has rolled back.
- **The configuration changed during the apply.** If someone edits the router between the read and the commit, Conn3x refuses to commit, since that would undo their change, and nothing is changed.
- **The confirm can't log in.** The router rolls the change back by itself within five minutes, by reboot unless the action is `reload`.

## Removal

A `vyos_hostname` step has no `on_remove`. When you delete it, Conn3x stops tracking the name and leaves the router as it is.

## From Ansible

`conn3x convert ansible` turns `vyos.vyos.vyos_hostname` tasks into `vyos_hostname` steps, with `config.hostname` as `name`. `state: merged` and `replaced` convert; `deleted`, `overridden`, `gathered`, `rendered` and `parsed` stay TODOs. So does a name the step would refuse, with the step's own message, so it shows in the convert output instead of failing `conn3x validate` later.
