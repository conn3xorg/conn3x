**Experimental.** New, and tested on GitHub's Windows Server 2022 and 2025 runners, not yet on a real server. See [Windows readiness](https://github.com/conn3xorg/conn3x/blob/main/docs/windows-readiness.md).

Use `windows_audit_policy` to set one subcategory of a Windows host's advanced audit policy, the setting `auditpol.exe` shows, such as auditing failed logons. Use one step per subcategory.

## Example usage

```hcl
step "audit_logon" {
  windows_audit_policy {
    subcategory = "Logon"
    success     = true
    failure     = true
  }
}
```

A GUID works too:

```hcl
step "audit_process_creation" {
  windows_audit_policy {
    subcategory = "{0CCE922B-69AE-11D9-BED3-505054503030}"
    success     = true
  }
}
```
<!-- reference -->
## How it works

`success` and `failure` are each left as they are when unset, and a step has to set at least one.

**Names and GUIDs.** Every subcategory has a GUID that's the same in every language and Windows version. `subcategory` takes:
- its English name, such as `Logon` or `Process Creation`, on a host in any language. Conn3x knows the GUID of every subcategory Microsoft documents in [MS-GPAC section 2.2.1.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/77878370-0712-47cd-997d-b07053429f6d). Case and spaces don't matter, so `User / Device Claims` and `User/Device Claims` are the same;
- its GUID, with or without braces;
- its name in the host's language, such as `Anmelden` on a German host. Conn3x asks the host for its subcategories' names, once, to find the GUID.

The GUID is kept in `guid`, and every read and write goes by it. A name that's none of these fails the plan.

**Reading.** On every plan, Conn3x asks Windows' audit API for the subcategory's flags, success and failure, which are the same in every language. `auditpol`'s own output is translated, so Conn3x doesn't read it. The API needs `SeSecurityPrivilege`, which an administrator holds, so the read enables it in its own PowerShell process for that run, and changes nothing else. To call the API, the read compiles a small type that can query and name subcategories but has no way to set one. `in_sync` is true when the subcategory has every setting the step sets.

**Applying.** Conn3x writes the whole setting through the same API: what the step sets, and the other as the host has it. Then it reads it back.

**Group Policy.** A Group Policy that sets advanced audit policy puts it back at its next refresh, so the step shows as out of sync again. When the read-back doesn't find the new setting, the apply fails and says a Group Policy may set it. Set it in that policy instead.

**Import.** With `import = true`, a step adopts the subcategory by its name or GUID. Every host has every subcategory, so a different setting imports and plans an update.

## Removal

Deleting a `windows_audit_policy` step leaves the setting as it is. There's no `on_remove`: a subcategory can't be absent, and Windows' default differs from one subcategory to the next, so there's nothing safe to put back.

## From Ansible

`conn3x convert ansible` turns `ansible.windows.win_audit_policy_system` tasks with `subcategory` into `windows_audit_policy` steps. In Ansible, `audit_type` is the whole setting: `success` in the list turns success auditing on and leaving it out turns it off, the same for `failure`, and `none` turns on neither. So the step sets both `success` and `failure`. Ansible checks the name against the host's `auditpol` list, so an English playbook names subcategories in English, which the step takes on any host. A task with `category` sets every subcategory in it, so it stays a TODO: give each subcategory its own step.
