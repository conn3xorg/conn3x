Use `windows_group` to keep a local group on a Windows host and make sure the right accounts are in it. Members are compared by SID, so `LAB\alice` and `lab\Alice` are the same account.

## Example usage

```hcl
step "app_admins" {
  windows_group {
    name        = "AppAdmins"
    description = "Can manage the app"
    members     = ["appsvc", "LAB\\alice"]
  }
}
```

```hcl
step "rdp_only_ops" {
  windows_group {
    name          = "Remote Desktop Users"
    members       = ["LAB\\ops"]
    authoritative = true
  }
}
```

A local account and a group for it, made in one circuit. The user step comes first, so its name resolves when the group's step applies:

```hcl
step "deploy_user" {
  windows_user {
    name        = "deploy"
    description = "Runs deployments"
    password_wo = "use an ephemeral variable here"
  }
}

step "deployers" {
  windows_group {
    name        = "Deployers"
    description = "Can deploy the app"
    members     = ["deploy"]
    on_remove   = "delete"
  }
}
```

Name members by SID when the name differs between hosts or languages. `S-1-5-32-545` is Users and `S-1-5-11` is Authenticated Users on every Windows host:

```hcl
step "log_readers" {
  windows_group {
    name    = "Event Log Readers"
    members = ["S-1-5-11"]
  }
}
```
<!-- reference -->
## How it works

**Members.** By default, `members` are added and nobody else is taken out. With `authoritative = true` the list is complete: anyone else is removed on apply. `authoritative` needs `members`, and a name listed twice, even in different case, is refused by `conn3x validate`. Leave `members` unset and membership is left as it is, so a step can own just a group's description. In a group the login Conn3x uses belongs to, such as `Administrators`, Conn3x refuses to remove the login or any group it gets its rights through, such as `Domain Admins`, so apply fails until the list keeps them.

A member that doesn't exist yet, such as a user a later step makes, shows the group as out of sync rather than failing the plan. At apply, a name that still doesn't resolve is an error.

**Reading.** On every plan, Conn3x reads the group with `Get-LocalGroup` and its members by SID with `Get-LocalGroupMember`, and turns each name in `members` into a SID. `in_sync` is true when the group exists, its description is the one you set, every member you listed is in it, and, with `authoritative`, nobody else is. A deleted domain or Entra account can leave a SID behind that no longer resolves, which makes `Get-LocalGroupMember` fail; Conn3x then lists the members through ADSI instead, so the plan still works, and with `authoritative` the dead SID counts as a member to take out.

**Applying.** A missing group is made with `New-LocalGroup`. Conn3x then sets the description if it differs, adds the members that are missing and, with `authoritative`, removes the rest, each by SID. It reads the group again afterwards and fails if it doesn't match. A group whose members and description already match is left alone.

**Descriptions.** Up to 48 characters, the most the LocalAccounts cmdlets take. The comparison is exact, so a change in case is drift.

**Renaming.** `name` names the group. A change in case only is an update, since Windows names ignore case. Any other change is a new group: the plan replaces the step, makes the new group, and leaves the old one unless `on_remove = "delete"`.

## Errors

- `group Deployers: no account named deploy`: at apply, a member still doesn't resolve. Make the account in an earlier step, or check the domain prefix.
- `this would take S-1-5-21-...-512 out of Administrators, and the login Conn3x uses gets its rights through it; that could lock Conn3x out`: with `authoritative`, the list leaves out the login or a group it's an administrator through. Add it to `members`.
- `authoritative needs members: the complete list`
- `member "lab\\alice" is listed twice; names ignore case`: Go quotes the name, so the backslash shows doubled.
- `group Deployers doesn't match what was set; something else changed it`: the read straight after the change didn't match.

## Removal

By default, deleting a `windows_group` step leaves the group and its members. With `on_remove = "delete"` it deletes the group.

## From Ansible

`conn3x convert ansible` turns `ansible.windows.win_group` tasks into `windows_group` steps, with `name` and `description`, and `ansible.windows.win_group_membership` tasks into steps with `members`. `state: pure` becomes `authoritative = true`. A `win_group` task with `state: absent`, which deletes the group, and a `win_group_membership` task with `state: absent`, which takes members out, stay TODOs: Conn3x adds members, or keeps the complete list.
