**Experimental.** Network devices are new, and this module may change between releases. It's tested against vJunos-switch 26.2R1.7 on a lab VM, not yet in CI.

Use `junos_vlan` to create a VLAN on a Juniper EX or QFX switch running ELS, and give it an ID. Junos keys VLANs by name, so the name is what the step owns, and changing `vlan_id` updates it in place. Only the ID is owned: interfaces and a description you add elsewhere are left alone. Removing the step deletes the VLAN, everything under it included, unless `on_remove = "forget"`. The change goes in like every Junos step does; see [`junos_config`](/modules/junos_config).

In `show configuration | display set` the VLAN this step owns is one statement, `set vlans users vlan-id 10`. Ports join it under `interfaces`, and a description sits under `vlans users`; neither is touched.

## Example usage

```hcl
step "users" {
  junos_vlan {
    name    = "users"
    vlan_id = 10
  }
}
```

One step per VLAN, from a map:

```hcl
step "vlans" {
  for_each = { users = 10, voice = 20, iot = 30 }

  junos_vlan {
    name    = item.key
    vlan_id = item.value
  }
}
```

A whole circuit that puts the same VLANs on two access switches, with a fourth kept on `on_remove = "forget"` so that deleting its step later leaves it, and its ports, in place:

```hcl
circuit "access" {
  hosts = { sw1 = "10.0.1.11", sw2 = "10.0.1.12" }

  ssh {
    user             = "ops"
    private_key_file = "~/.ssh/id_ed25519"
  }

  step "vlans" {
    for_each = { users = 10, voice = 20, iot = 30 }

    junos_vlan {
      name    = item.key
      vlan_id = item.value
    }
  }

  step "legacy" {
    junos_vlan {
      name      = "legacy"
      vlan_id   = 99
      on_remove = "forget"
    }
  }
}
```
<!-- reference -->
## How it works

**Reading.** On every refresh, Conn3x reads `show configuration | display set` and looks for the exact statement `set vlans <name> vlan-id <vlan_id>`. `in_sync` is true only when it's there. While a `commit confirmed` is waiting for its confirm, the step counts as out of sync, with a warning, since the VLAN may yet roll back.

**Planning.** `name` is the VLAN's identity on Junos, so changing it plans a replacement: a new VLAN, and the old one removed under `on_remove`. Changing `vlan_id` is an in-place update of the same VLAN.

**Applying.** When the statement is missing, the step sends `set vlans <name> vlan-id <vlan_id>`, and nothing when it's already there. The line joins the rest of the circuit's Junos lines for the device, is checked with `commit check` in `configure private`, and goes live in the circuit's single `commit confirmed`, confirmed over a new login after `confirm_after`.

**Drift.** A VLAN deleted by hand, or given another ID, shows as out of sync on the next plan, and the next apply sets it again.

## Validation

Conn3x checks both arguments at `conn3x validate`, before it connects:

- `name` must start with a letter and be letters, digits, hyphens, underscores and dots, at most 64 characters: `name "10users" must start with a letter and be letters, digits, hyphens, underscores and dots, at most 64 characters`.
- `vlan_id` must be 1 to 4094: "vlan_id must be between 1 and 4094, not 0".

## Removal

`on_remove` defaults to `"delete"`. Removing the step sends `delete vlans <name>`, which takes the whole VLAN, description and anything else under it included, and sends nothing if the VLAN is already gone. With `on_remove = "forget"`, Conn3x stops tracking it and leaves it on the switch.

## From Ansible

`conn3x convert ansible` turns `junipernetworks.junos.junos_vlans` tasks into a `junos_vlan` step per VLAN in `config`, with `name` and `vlan_id`, both needed. Only `state: merged`, the default, converts. A VLAN with `l3_interface` stays a TODO.
