**Experimental.** New, and tested on GitHub's Windows Server 2022 and 2025 runners, not yet on a real server. See [Windows readiness](https://github.com/conn3xorg/conn3x/blob/main/docs/windows-readiness.md).

Use `windows_security_policy` to set one key of a Windows host's local security policy: password length and age, account lockout, the legacy audit categories, and the security options under Registry Values. It edits what `secedit /export` shows, as Ansible's `community.windows.win_security_policy` does, and the plan shows the host's value next to yours.

## Example usage

```hcl
step "min_password_length" {
  windows_security_policy {
    section = "System Access"
    key     = "MinimumPasswordLength"
    value   = "14"
  }
}
```

```hcl
step "lockout_after_five" {
  windows_security_policy {
    section = "System Access"
    key     = "LockoutBadCount"
    value   = "5"
  }
}
```

```hcl
step "no_blank_password_logons" {
  windows_security_policy {
    section = "Registry Values"
    key     = "MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LimitBlankPasswordUse"
    value   = "4,1"
  }
}
```
<!-- reference -->
## How it works

**Sections and keys.** The step covers what `secedit /export /cfg policy.inf /areas SECURITYPOLICY` writes, such as `[System Access]`, `[Event Audit]` and `[Registry Values]`. Run that command on the host to see the names. They're the same English names on every Windows language. A section the export doesn't have fails the plan and lists the ones it does. A key the section doesn't list yet, such as a security option nobody set, shows as out of sync, and apply sets it. If the key still isn't there afterwards, Windows doesn't know it, and apply fails.

**`[Event Audit]` and advanced audit policy.** The `[Event Audit]` keys are Windows' legacy audit categories. Once any advanced audit subcategory is set, as [`windows_audit_policy`](/modules/windows_audit_policy) does, Windows ignores them, because "Audit: Force audit policy subcategory settings to override audit policy category settings" (`SCENoApplyLegacyAuditPolicy`) is on by default. A step can then show `[Event Audit]` as applied while it has no effect. Use `windows_audit_policy` for auditing instead.

`Privilege Rights` is refused: user rights belong to `windows_user_right`, which sets them by SID through LSA. Ansible gives the same advice.

**Values.** Write the value as `secedit` prints it:

| Kind | Example | Notes |
|------|---------|-------|
| Number | `"14"` | Compared as a number, so `"014"` matches `14`. |
| Text | `"\"Guest\""` or `"Guest"` | Quotes around the whole value don't count, the same as in Ansible. Case does. |
| Registry Values | `"4,1"` | The registry type, a comma, then the data: `4` is a DWORD, `1` a string, `7` a multi-string. |

**Plan.** `current` holds the host's value when it differs from `value`, so a plan after drift shows it going from, say, `"8"` to `"14"`. It's null when the section doesn't list the key.

**Group Policy.** On a domain member, a Group Policy that sets the same key wins: it puts its value back at the next refresh, about every 90 minutes, and the step shows as out of sync again. If the value doesn't stick right after apply, apply fails and says so. Set the key in that Group Policy instead.

**Import.** `import = true` adopts the key by its section and key. A different value, or a key the section doesn't list yet, imports and plans an update.

**Temporary files.** `secedit` only reads and writes files. Each plan and apply makes a new folder under the Windows folder, where only administrators can create one, with access for SYSTEM and Administrators alone, so no other user can read the export or swap the file `secedit` imports. The folder is deleted when `secedit` finishes, whether it worked or not. The write sets just the one key, with `secedit /configure /areas SECURITYPOLICY` and a database made for that run.

## Removal

Deleting a `windows_security_policy` step leaves the key as it is. There's no `on_remove`, the same as `windows_firewall_profile`: Conn3x doesn't keep the value the key had before. To go back to it, change `value` to it and apply before you delete the step.

## From Ansible

`conn3x convert ansible` turns `community.windows.win_security_policy` tasks into `windows_security_policy` steps, with `section`, `key` and `value` as they are. A task stays a TODO, with the reason, when its section is `Privilege Rights`, which belongs to `windows_user_right`, or its value is empty, which Ansible takes as leaving the key unset.
