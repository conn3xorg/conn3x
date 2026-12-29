**Experimental.** Network devices are new, and this module may change between releases. It's tested against a parsed running configuration only, not yet on a lab device, so try it on one first.

Use `ios_hostname` to name a Cisco IOS XE device. The change goes in like every IOS step does: under a revert timer, then a confirm over a new login and `write memory`, once per device per circuit. See [`ios_config`](/modules/ios_config), including the configuration archive it needs.

On IOS the name is the top-level `hostname` line of `show running-config`, and that line is all this step owns. IOS has no candidate configuration and no dry run: each line is live as soon as it's in. The revert timer is what makes a bad change undoable.

## Example usage

```hcl
step "name" {
  ios_hostname {
    name = each.key
  }
}
```

A whole circuit for two edge routers, logging in unprivileged and going through `enable` with a password kept in a file:

```hcl
circuit "edge" {
  hosts = { edge01 = "10.0.2.1", edge02 = "10.0.2.2" }

  ssh {
    user                 = "ops"
    private_key_file     = "~/.ssh/id_ed25519"
    become               = true
    become_password_file = "~/.conn3x/enable-password"
  }

  step "name" {
    ios_hostname {
      name = each.key
    }
  }
}
```
<!-- reference -->
## How it works

**Names.** IOS takes letters, digits and hyphens. A name starts with a letter, ends with a letter or digit, and runs to 63 characters at most, as Cisco's command reference sets out. An all-digit name is refused before anything reaches the device. So is a dotted name: `edge01.example.com` fails `conn3x validate` with

```text
hostname "edge01.example.com" must start with a letter, end with a letter or digit, and hold only letters, digits and hyphens, at most 63 characters
```

**In sync.** The step compares the top-level `hostname` line without regard to case, since Cisco doesn't promise to keep it. So a change of case alone isn't applied: with `Edge01` on the device, `name = "EDGE01"` is already in sync, and nothing is sent. A refresh also counts the step as out of sync, with a warning, while any change on the device waits for `configure confirm`.

**Applying.** A different name sends one line, `hostname <name>`; IOS replaces the old name with it. Before typing anything, Conn3x checks `show archive` for a configuration archive and `show archive config rollback timer` for a change already waiting, and refuses if either is wrong. Then it types the line under `configure terminal revert timer 5`, waits `confirm_after` (30 seconds by default), and logs in again to run `configure confirm` and `write memory`. A name that already matches sends nothing.

**Drift.** A rename by hand shows as out of sync on the next plan, and the next apply sets the name back.

## Common errors

- **No configuration archive.** The revert timer needs one, so Conn3x refuses: "this device has no configuration archive, which the revert timer needs to roll a change back." Configure `archive` with `path flash:conn3x` (or `path unix:conn3x` on IOL).
- **A change is already waiting.** "a change on this device is waiting for configure confirm", from an earlier apply or by hand. It rolls back when its timer runs out; or confirm or revert it by hand, then apply again.
- **`become_password_file` without `become = true`.** Refused at validate: the file is the enable password, which is only sent with `become`.
- **`agent` in the `ssh` block.** Refused: an IOS login has the CLI, not a shell.
- **`write memory` didn't say `[OK]`.** The name is live but may not survive a reload, and the error says so.

## Removal

When you delete an `ios_hostname` step, Conn3x stops tracking it. The device keeps its name; Conn3x never sends `no hostname`.

## From Ansible

`conn3x convert ansible` turns `cisco.ios.ios_hostname` tasks into `ios_hostname` steps, with `config.hostname` as `name`. `state: merged` and `replaced` convert; `deleted`, `overridden`, `gathered`, `rendered` and `parsed` stay TODOs. So does a name the step would refuse, with the step's own message, so it shows in the convert output instead of failing `conn3x validate` later.
