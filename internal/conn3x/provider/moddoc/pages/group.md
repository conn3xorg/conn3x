Use `group` to create a local group and, if you choose, pin its group ID. Create groups before the [`user`](/modules/user) steps that put people in them.

## Example usage

Create a group:

```hcl
step "developers" {
  group {
    name = "developers"
  }
}
```

Create a system group with a fixed ID:

```hcl
step "app_group" {
  group {
    name   = "app"
    gid    = 990
    system = true
  }
}
```

Create several groups, one instance per group and host:

```hcl
step "groups" {
  for_each = ["developers", "operators", "auditors"]
  group {
    name = item.value
  }
}
```

Give a service account a group with the same fixed ID on every host, so files on shared storage have the same owner everywhere, then make the account in it:

```hcl
step "app_group" {
  group {
    name   = "app"
    gid    = 990
    system = true
  }
}

step "app_user" {
  user {
    name        = "app"
    uid         = 990
    group       = "app"
    system      = true
    create_home = false
    shell       = "/usr/sbin/nologin"
  }
}
```

Remove a group when its step goes, rather than leaving it on the host:

```hcl
step "contractors" {
  group {
    name      = "contractors"
    on_remove = "delete"
  }
}
```
<!-- reference -->
## How it works

**Reading.** Every plan reads the group with `getent group` and records its ID.

**Applying.** A new group is created with `groupadd`, with `-g` when you set `gid` and `-r` when you set `system = true`. `system` only matters when the group is created. If the group exists with a different ID than `gid`, Conn3x changes it with `groupmod -g`. Leave out `gid` and Conn3x keeps whatever ID the host gave the group.

**Plan.** A plan shows a change when the group is missing, or when `gid` is set and the host's ID differs. Without `gid`, the plan records the ID the host has, and you can read it as `conn3x_group.<circuit>__<step>["<host>"].gid`.

**Drift.** If someone deletes the group, the next plan creates it again. If someone changes its ID and the step sets `gid`, the next plan changes it back. Members aren't part of a `group` step: who's in a group is set on each [`user`](user.md) step, with `group` and `groups`.

**Checking the result.** After the apply, Conn3x reads the group again. If it still doesn't match, the apply fails with `group <name> does not match the configuration after applying`.

**Names.** Group names start with a lowercase letter or `_`, followed by up to 31 lowercase letters, digits, `-` or `_`. Conn3x checks this before connecting to the host.

## Common errors

- `group name "Dev" is not valid`: the name has a capital letter, or another character outside the rule above. `conn3x validate` catches it.
- `gid must not be negative`: `gid` is below zero.
- `groupadd: ...` or `groupmod: ...`: the host's own tool refused, for example because another group already has that ID. Conn3x passes its message on, prefixed with the tool's name.
- `groupdel: ...`: with `on_remove = "delete"`, the host refused to remove the group, for example because it's still a user's primary group.

## Removal

When you delete a `group` step, `on_remove` decides what happens on the host. The default, `"forget"`, leaves the group. `"delete"` removes it with `groupdel`.

## From Ansible

`conn3x convert ansible` turns `group` tasks into `group` steps, carrying over `gid` and `system`. A task with `state: absent` stays a TODO, as does a `gid` that isn't a whole number.
