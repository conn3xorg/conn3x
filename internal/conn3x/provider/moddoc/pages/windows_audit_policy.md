Use `windows_audit_policy` to set one subcategory of a Windows host's advanced audit policy, the setting `auditpol.exe` reads and writes, such as auditing failed logons. Use one step per subcategory.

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

On a host in another language, give the subcategory's GUID, which is the same everywhere:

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

`subcategory` is a name as `auditpol /list /subcategory:*` prints it on the host, or the GUID that `auditpol /list /subcategory:* /v` prints beside it. `success` and `failure` are each left as they are when unset, and a step has to set at least one.

**Names and GUIDs.** Windows translates subcategory names: Logon is Anmelden on a German host. The first read asks `auditpol` for the name it was given and keeps the subcategory's GUID in `guid`, and every read and write after that uses the GUID. A name the host doesn't know fails the plan, and the error says to give the host's own name or the GUID.

**Reading.** On every plan, Conn3x runs `auditpol /get /subcategory:<name or GUID> /r` and reads its CSV. The header and the setting are translated too, so Conn3x finds the row by its GUID. It knows the settings in English and German. A host in another language fails the read with the text `auditpol` gave, so open an issue with it. `in_sync` is true when the subcategory has every setting the step sets.

**Applying.** Conn3x runs `auditpol /set /subcategory:<GUID>` with `/success:enable` or `/success:disable`, and the same for `/failure`, only for the settings the step sets, then reads them back.

**Group Policy.** A Group Policy that sets advanced audit policy puts it back at its next refresh, so the step shows as out of sync again. When the read-back doesn't find the new setting, the apply fails and says a Group Policy may set it. Set it in that policy instead.

**Import.** With `import = true`, a step adopts the subcategory by its name or GUID. Every host has every subcategory, so a different setting imports and plans an update.

## Removal

Deleting a `windows_audit_policy` step leaves the setting as it is. There's no `on_remove`: a subcategory can't be absent, and Windows' default differs from one subcategory to the next, so there's nothing safe to put back.

## From Ansible

`conn3x convert ansible` turns `ansible.windows.win_audit_policy_system` tasks with `subcategory` into `windows_audit_policy` steps. In Ansible, `audit_type` is the whole setting: `success` in the list turns success auditing on and leaving it out turns it off, the same for `failure`, and `none` turns on neither. So the step sets both `success` and `failure`. A task with `category` sets every subcategory in it, so it stays a TODO: give each subcategory its own step.
