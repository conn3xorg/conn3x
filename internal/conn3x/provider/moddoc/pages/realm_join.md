**Tested against a Samba domain controller in containers, not yet against Windows Server or in CI.** The e2e test joins Rocky Linux 10 and Ubuntu 24.04 containers to it, plans again with no changes, resolves a domain user with `id`, applies again without joining again, and leaves with `on_remove = "leave"`. It runs only when you ask for it, on rootful Podman. See [maturity](/reference/maturity).

Use `realm_join` to put a Linux server in the same Active Directory domain as your Windows ones, so people log in with their domain accounts and sudo rules can come from AD groups. It runs `realm join`, which also sets up sssd, nsswitch and PAM, so there's nothing to configure by hand afterwards. On Windows, [`windows_domain_membership`](windows_domain_membership.md) does the same job.

The host has to find the domain first: its DNS must resolve the domain's SRV records, which usually means pointing it at a domain controller.

## Example usage

Install the tools, then join. Steps run in the order they're written. These are Rocky Linux's packages:

```hcl
step "ad_tools" {
  for_each = ["realmd", "sssd", "adcli", "oddjob", "oddjob-mkhomedir", "krb5-workstation"]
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

`krb5-workstation` brings `klist`, which the step needs to read a keytab the host already has, as **Another domain** below explains.

Ubuntu and Debian need more. realmd there asks PackageKit whether its packages are installed, and without `packagekit` it says they aren't. adcli needs `/etc/krb5.conf` to name the domain's realm as `default_realm`, and `krb5-user` writes that file from a debconf answer. Installed without one, as the `package` step does, it doesn't stop to ask: it names `ATHENA.MIT.EDU`, MIT's example realm. So answer first:

```hcl
step "krb5_realm" {
  debconf {
    name     = "krb5-config"
    question = "krb5-config/default_realm"
    vtype    = "string"
    value    = "AD.EXAMPLE.COM"
  }
}

step "ad_tools" {
  for_each = ["realmd", "sssd", "sssd-tools", "adcli", "libnss-sss", "libpam-sss", "packagekit", "krb5-user"]
  package {
    name = item.value
  }
}
```

The answer only counts when `krb5-user` is first installed. On a host that already has it, or has an `/etc/krb5.conf` you manage another way, check that `default_realm` names the domain's realm.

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

realmd lists the domains it configured, and any sssd domain whose `id_provider` is `ad` or `ipa`. A host joined by hand with `adcli`, or set up with sssd's `ldap` provider, doesn't show. So when `realm list` shows none, the apply looks for a membership made some other way, and refuses to join over one. It checks three things:

- `/etc/krb5.keytab` holding keys for another Kerberos realm, read with MIT's `klist -k`. A keytab with keys and no `klist` to read it is an error that says which package to install. Heimdal's `klist` has no `-k`, so it's an error too.
- A `[domain/...]` section in `/etc/sssd/sssd.conf` or `/etc/sssd/conf.d/*.conf` named for anything but `domain`, such as one for sssd's `ldap` provider.
- `/etc/samba/smb.conf` with `security = ads` and another `realm`, or none, or with `security = domain`. Where `testparm` is installed, the step asks it for both, so Samba reads its own file, includes and defaults included; a file `testparm` can't load is an error. Without `testparm`, the step reads the file itself and follows its `include =` lines. An include it can't follow is an error: one that isn't a plain absolute path, such as one with a `%m` macro, one that includes itself, or one nested more than 8 deep. An included file that isn't there is skipped, as Samba skips it; Rocky Linux's own `smb.conf` includes one. A file with no `security` line, or one `testparm` reads as anything but `ADS` or `DOMAIN`, is no evidence.

Anything else, such as a domain joined with winbind and its configuration somewhere else, isn't detected. `realm leave` removes its own realm's keys from the keytab, so leaving with realmd doesn't stand in the way of joining another domain.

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
