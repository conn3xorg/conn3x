**Experimental.** Every change tests it on hosts without SELinux; with SELinux on, only the nightly runs on real Rocky Linux servers do. See [maturity](/reference/maturity).

Use `selinux_permissive` when one service trips SELinux and you'd rather not switch the whole host to permissive while you work out the policy. The domain you name, such as `httpd_t`, has its denials logged to the audit log rather than enforced, and everything else on the host stays enforcing. Take the step out of the circuit once the policy is written, and the domain is enforcing again.

On a host without SELinux the step reads in sync and does nothing, so one circuit can cover Debian and Rocky Linux alike.

## Example usage

Let the web server run unconfined by SELinux while you collect its denials. `semanage` comes from the `policycoreutils-python-utils` package:

```hcl
step "semanage" {
  package {
    name = "policycoreutils-python-utils"
  }
}

step "httpd_permissive" {
  selinux_permissive {
    domain = "httpd_t"
  }
}
```

Keep the domain permissive even after the step is gone:

```hcl
step "app_permissive" {
  selinux_permissive {
    domain    = "myapp_t"
    on_remove = "forget"
  }
}
```
<!-- reference -->
## How it works

**Reading.** On every plan, Conn3x lists the customized permissive domains with `semanage permissive -E`, which leaves out the domains the policy itself makes permissive. `in_sync` is true when `domain` is on that list. A domain the policy already makes permissive isn't on it, so the first plan shows a change for one of those too. Conn3x runs `semanage` with `LANGUAGE` cleared, so a translated host reads the same and errors come back in English. On a host where `selinuxenabled` isn't installed or says SELinux is off, `in_sync` is true and nothing is read. That includes a container on an SELinux host, which sees the host's `/sys/fs/selinux` but can't change its policy. With SELinux enabled, the step fails if `semanage` isn't installed.

**Applying.** Conn3x runs `semanage permissive -a` with the domain. A domain the loaded policy doesn't define fails here, with `semanage`'s own error.

**Validation.** `domain` must be letters, digits and `_`, ending in `_t`. A domain containing `permissive_` is refused too: `semanage` stores each domain as a module named `permissive_<domain>` and splits on that word to read it back, so such a domain would never read in sync. Anything refused is refused before Conn3x connects.

**Reboots.** The change lives in the SELinux policy store, so it holds across reboots.

**Changes.** Changing `domain` replaces the step, and `on_remove` decides what happens to the old domain.

## Removal

When you delete a `selinux_permissive` step, `on_remove` decides what happens on the host. The default, `"delete"`, runs `semanage permissive -d` if the domain is still on the customized list, and the domain is enforcing again. `"forget"` leaves it permissive.
