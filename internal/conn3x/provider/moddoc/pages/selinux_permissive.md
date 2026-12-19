`selinux_permissive` makes one SELinux domain permissive while the rest of the host stays enforcing. Use it to diagnose an application's policy without switching SELinux to permissive for the whole host. On a host without SELinux the step reads in sync and does nothing.

## Example usage

Make the web server domain permissive while investigating a policy issue:

```hcl
step "httpd_permissive" {
  selinux_permissive {
    domain = "httpd_t"
  }
}
```

Set `permissive = false` to remove a local permissive customization while keeping the step in the circuit.

`semanage` comes from `policycoreutils-python-utils` on Fedora and Rocky Linux. Add a package step for it before this step when the host needs it.
<!-- reference -->
## How it works

**Reading.** Conn3x reads `semanage permissive -l` and checks the named domain in both the built-in and customized sections. A domain already permissive by policy is in sync. Only customized domains can be removed with `semanage permissive -d`.

**Applying.** With `permissive = true` (the default), Conn3x runs `semanage permissive -a` only when the domain isn't already permissive. With `permissive = false`, it removes a local customization. A policy-defined permissive domain cannot be made enforcing this way, so Conn3x reports an error for that state. Command errors fail the step. If SELinux is disabled or `selinuxenabled` is unavailable, the step does nothing and reads in sync, following `selinux_port`.

**Removal.** `on_remove` defaults to `"forget"`, which leaves the customization. Set it to `"delete"` to remove a local customization when the step is removed. Conn3x only runs the delete if the previous desired state was `permissive = true`; removing a `permissive = false` step leaves any later customization alone. If policy already makes the domain permissive, Conn3x leaves that policy alone because `semanage -d` cannot remove a policy-defined domain.

**From Ansible.** `conn3x convert ansible` converts `community.general.selinux_permissive` with either `domain` or its `name` alias and maps the required `permissive` value to the desired state. Tasks missing either required value stay for review. If both `domain` and `name` are set to different values, the task stays for review because Ansible uses the alias value. Unsupported fields remain in the converter's review warnings.
