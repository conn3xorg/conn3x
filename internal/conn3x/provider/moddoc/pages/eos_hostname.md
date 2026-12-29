**Experimental.** Network devices are new, and this module may change between releases. It's tested against cEOS-lab 4.37.0F on a local machine, not yet in CI.

Use `eos_hostname` to name an Arista EOS switch. The change goes through a config session with a revert timer, like every EOS step, including the wait before the confirm, which since v0.10.0 is paid once per switch per apply, not once per step; see [`eos_config`](/modules/eos_config).

On EOS the name is one top-level line of the running config, `hostname leaf1`, and that line is all this step owns. Nothing else in the config changes. Like every EOS commit, it ends with the running config copied to startup-config.

## Example usage

```hcl
step "name" {
  eos_hostname {
    name = each.key
  }
}
```

A whole circuit for two leaf switches, each named after its key, with a domain-style name that EOS takes as it is:

```hcl
circuit "leafs" {
  hosts = { "leaf1.dc1" = "10.0.0.11", "leaf2.dc1" = "10.0.0.12" }

  ssh {
    user             = "ops"
    private_key_file = "~/.ssh/id_ed25519"
  }

  step "name" {
    eos_hostname {
      name = each.key
    }
  }
}
```
<!-- reference -->
## How it works

**Reading.** On every refresh, Conn3x reads `show running-config` and looks for the top-level line `hostname <name>`. `in_sync` is true only when that exact line is there. The match is exact, case included, so `Leaf1` on the switch and `name = "leaf1"` plan a change.

**Planning.** When the line is missing or different, the plan shows an in-place update. A new `name` is an update too, never a replacement, since a switch has exactly one name.

**Applying.** The step adds one line, `hostname <name>`, to the switch's config session for this apply. EOS replaces the old name with it; there's no `no hostname` first. The circuit's `conn3x_eos_commit` then commits the session with a five-minute revert timer, waits `confirm_after` (30 seconds by default), confirms over a new SSH login and runs `copy running-config startup-config`, so the name survives a reload. A name that's already right adds nothing, and an apply where every EOS step is in sync opens no session at all.

**Drift.** If someone renames the switch by hand, the next plan shows the step out of sync, and the next apply puts the name back.

## Names

`name` must be 1 to 64 characters of letters, digits, hyphens and dots, and start and end with a letter or digit. Conn3x checks this at `conn3x validate`, before it connects. A name it refuses fails with:

```text
hostname "leaf_1" must be letters, digits, hyphens and dots, starting and ending with a letter or digit, at most 64 characters
```

## Common errors

- **`agent` in the `ssh` block.** Refused, since an EOS login has the switch's CLI, not a shell: "The conn3x agent needs a shell, and an EOS login has the switch's CLI instead."
- **`become_password_file` without `become = true`.** Refused: the file is the enable password, which is only sent with `become`.
- **`confirm_after` out of range.** It must be at least `5s` and under `4m`, so the confirm lands before the five-minute revert timer.
- **The confirm can't log in.** The error says the change was committed with a revert timer but couldn't be confirmed over a new connection, and EOS rolls it back by itself.
- **The config changed under the apply.** If someone edits the running config while the session is open, the commit is refused and nothing changes, since committing would undo their edit.

## Removal

An `eos_hostname` step has no `on_remove`. When you delete it, Conn3x stops tracking the name and leaves the switch as it is; it never sends `no hostname`.

## From Ansible

`conn3x convert ansible` turns `arista.eos.eos_hostname` tasks into `eos_hostname` steps, with `config.hostname` as `name`. `state: merged` and `replaced` convert; `deleted`, `overridden`, `gathered`, `rendered` and `parsed` stay TODOs. So does a name the step would refuse, with the step's own message, so it shows in the convert output instead of failing `conn3x validate` later.
