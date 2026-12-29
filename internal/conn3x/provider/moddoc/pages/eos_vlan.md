**Experimental.** Network devices are new, and this module may change between releases. It's tested against cEOS-lab 4.37.0F on a local machine, not yet in CI.

Use `eos_vlan` to create a VLAN on an Arista EOS switch and give it a name. Removing the step deletes the VLAN, unless `on_remove = "forget"`. The change goes through a config session with a revert timer, like every EOS step, including the wait before the confirm, which since v0.10.0 is paid once per switch per apply, not once per step; see [`eos_config`](/modules/eos_config).

On EOS a VLAN lives in the running config as a `vlan 10` block, with `name users` under it when it has a name. The step owns that whole block. `interface` lines that put ports in the VLAN aren't part of it; set those with [`eos_interface`](/modules/eos_interface).

## Example usage

```hcl
step "users" {
  eos_vlan {
    vlan_id = 10
    name    = "users"
  }
}
```

One step per VLAN, from a map:

```hcl
step "vlans" {
  for_each = { users = 10, voice = 20, iot = 30 }

  eos_vlan {
    vlan_id = item.value
    name    = item.key
  }
}
```

A whole circuit that gives two leaf switches the same three VLANs, plus a fourth with `on_remove = "forget"`, so deleting its step later leaves that VLAN on the switches:

```hcl
circuit "leafs" {
  hosts = { leaf1 = "10.0.0.11", leaf2 = "10.0.0.12" }

  ssh {
    user             = "ops"
    private_key_file = "~/.ssh/id_ed25519"
  }

  step "vlans" {
    for_each = { users = 10, voice = 20, iot = 30 }

    eos_vlan {
      vlan_id = item.value
      name    = item.key
    }
  }

  step "legacy" {
    eos_vlan {
      vlan_id   = 99
      name      = "legacy"
      on_remove = "forget"
    }
  }
}
```
<!-- reference -->
## How it works

**Reading.** On every refresh, Conn3x reads `show running-config` and looks for the VLAN. EOS prints a VLAN with a name as its own block, and VLANs with nothing set under them together on one line, as in `vlan 30,40-42`. The step finds its VLAN either way. `in_sync` is true when the VLAN is there with this `name` and no other line under it, or, with `name` unset, when it's there with no name.

**Planning.** `vlan_id` is the VLAN's identity, so changing it plans a replacement: a new VLAN, and the old one removed under `on_remove`. Changing `name` is an in-place update.

**Applying.** A new VLAN with a name sends `vlan 10` and `name users`; without one, only `vlan 10`. The step owns the block exactly, so any other line under it goes with its `no` form. Renaming sends `vlan 10`, `no name users`, then `name staff`. Unsetting `name` sends `vlan 10` and `no name users`, which puts back the switch's default name, such as `VLAN0010`. A VLAN that already matches sends nothing. The lines go into the switch's config session for this apply, committed once per switch by the circuit's `conn3x_eos_commit` and saved with `copy running-config startup-config`.

**Drift.** A VLAN deleted or renamed by hand shows as out of sync on the next plan, and the next apply puts it back.

## Validation

Conn3x checks both arguments at `conn3x validate`, before it connects:

- `vlan_id` must be 1 to 4094: "vlan_id must be between 1 and 4094, not 4095".
- `name` must be one word, with no spaces or control characters, of at most 32 characters: "name must be one word of at most 32 characters".

## Removal

`on_remove` defaults to `"delete"`: removing the step sends `no vlan 10`, and sends nothing if the VLAN is already gone. With `on_remove = "forget"`, Conn3x stops tracking the VLAN and leaves it on the switch.

## From Ansible

`conn3x convert ansible` turns `arista.eos.eos_vlans` tasks into an `eos_vlan` step per VLAN in `config`, with `vlan_id` and `name`. `state: merged`, the default, and `replaced` convert. `overridden` and `deleted` remove VLANs the play doesn't name, so they stay TODOs. Under `merged`, a VLAN without `name` also stays a TODO: Ansible leaves the name the switch has, while this step without `name` takes it back to the default. Set `name`, or use `replaced`, which resets it too. A VLAN with `state: suspend` stays a TODO, and so does one this step would refuse, with the step's own message.
