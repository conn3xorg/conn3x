**Tested against a Samba domain controller in containers, not yet against Windows Server or in CI.** The e2e test joins Rocky Linux 10 and Ubuntu 24.04 containers to it, plans again with no changes, resolves a domain user with `id`, applies again without joining again, and leaves with `on_remove = "leave"`. It runs only when you ask for it, on rootful Podman. See [maturity](/reference/maturity).

Use `realm_join` to put a Linux server in the same Active Directory domain as your Windows ones, so people log in with their domain accounts and sudo rules can come from AD groups. It runs `realm join`, which also sets up sssd, nsswitch and PAM, so there's nothing to configure by hand afterwards. On Windows, [`windows_domain_membership`](windows_domain_membership.md) does the same job.

The host has to find the domain first: its DNS must resolve the domain's SRV records, which usually means pointing it at a domain controller.

## Example usage

Install the tools, then join. Steps run in the order they're written. These are Rocky Linux's packages:

```hcl
step "ad_tools" {
  for_each = ["realmd", "sssd", "adcli", "oddjob", "oddjob-mkhomedir"]
  package {
    name = item.value
  }
}

step "join" {
  realm_join {
    domain      = "ad.example.com"
    username    = "joiner"
    password_wo = "use an ephemeral variable here"
  }
}
```

On Ubuntu and Debian, install `realmd`, `sssd`, `sssd-tools`, `adcli`, `libnss-sss`, `libpam-sss` and `packagekit` instead: realmd there asks PackageKit whether its packages are installed, and without it says they aren't. adcli also needs `/etc/krb5.conf` to name the domain's realm as `default_realm`, which a `file` step can write.

Put the computer account in an OU of its own, under a name you choose, and take the host out of the domain when the step goes:

```hcl
step "join" {
  realm_join {
    domain        = "ad.example.com"
    username      = "joiner"
    password_wo   = "use an ephemeral variable here"
    ou            = "OU=Linux,OU=Servers,DC=ad,DC=example,DC=com"
    computer_name = "WEB01"
    on_remove     = "leave"
  }
}
```

In a real configuration, set `password_wo` from a variable with `ephemeral = true`, as [Secrets in files](/concepts#secrets-in-files) shows.
<!-- reference -->
## How it works

**Reading.** Every plan runs `realm list` and reads the domains the host is a member of. If `domain` is one of them, the plan is quiet. If it isn't, the plan shows a change and the apply joins. A `realm list` that fails, or prints something the step can't parse, is an error, never "not joined". So is a realmd that's masked or doesn't answer on D-Bus: the step asks it over `busctl` (or `gdbus`) first, because on Rocky Linux 10 `realm list` prints nothing and succeeds when realmd is masked, which would read as no domain.

**Joining.** Before it changes anything, the apply checks that it runs as root and that `realm`, `sssd` and `adcli` are installed, and names whatever is missing, with its package. realm itself names any other package it needs, such as `oddjob` on Rocky Linux. Then it runs `realm join --unattended` with `username`, `ou` and `computer_name`, and reads `realm list` again to check the host is in. `username`, `ou` and `computer_name` are used only then: changing them later doesn't join again.

**Another domain.** A host that `realm list` shows in a different domain is refused, with the domain it's in. The step never leaves one domain to join another. If the host should move, run `realm leave` on it first.

realmd only sees domains it joined itself, so when `realm list` shows none, the apply also looks for a membership made some other way, and refuses to join over one. It checks three things:

- `/etc/krb5.keytab` holding keys for another Kerberos realm, read with `klist -k`. Without `klist` the keytab isn't checked.
- A `[domain/...]` section in `/etc/sssd/sssd.conf` or `/etc/sssd/conf.d/*.conf` named for anything but `domain`, such as one for sssd's `ldap` provider.
- `security = ads` in `/etc/samba/smb.conf` with another `realm`, or none.

Anything else, such as a domain joined with winbind and its configuration somewhere else, isn't detected. A domain left with `realm leave` can leave its keytab behind, which this check then finds: remove the old keys before joining another domain.

**Changing `domain`.** A joined step whose `domain` changes, or which now reaches another machine, is refused at apply, without touching the host. It's never replaced, because a replacement would run `realm leave` with `on_remove = "leave"`. Remove the step, apply, and add a new one.

## Keeping the password off the command line

`realm join` has no option that takes a password. It asks for one, and when its standard input isn't a terminal it reads one line from it. `--unattended` stops it from prompting on a terminal, so it can never hang waiting for someone to type. Conn3x sends the password on standard input and nowhere else: not in the command line, where `ps` would show it, not in the environment, and not in the plan or state. An error has the password taken out before you see it.

The password can't hold a line break, since `realm` reads only the first line.

**With `become` through sudo, check the host's sudoers.** If `log_input` or `log_stdin` is set for the account Conn3x logs in as, by a `Defaults` line or a `LOG_INPUT` tag, sudo records the standard input of every command it runs, and the password is in that I/O log. Conn3x can't reliably tell from outside, since sudoers can set it per user, per command or per host, so it doesn't check. Turn it off for that account, or log in as root. `doas` has no I/O logging, so it doesn't have this problem.

## Removal

When you delete a `realm_join` step, `on_remove` decides what happens on the host. The default, `"forget"`, leaves it in the domain, since leaving cuts off everyone who logs in with a domain account. `"leave"` runs `realm leave`, which takes this host's sssd and Kerberos configuration away. It doesn't delete the computer account in the domain; do that in Active Directory if you want it gone.

`"leave"` doesn't know who joined the host. A step added to a host that was already in `domain` plans no join, and adopts the membership it found. With `on_remove = "leave"`, removing that step still takes the host out.

## From Ansible

Ansible's community.general collection has no module for `realm`, so most playbooks run `realm join` from `command` or `shell`, often through `expect` for the password. `conn3x convert ansible` leaves those tasks as they are. Replace them with a `realm_join` step by hand.
