Use `ssh_certificate` to sign SSH keys with your own certificate authority, so you stop copying `known_hosts` and `authorized_keys` files around. Sign each host key with a host CA and your clients trust every host through one `@cert-authority` line. Sign each login key with a user CA and every sshd trusts it through `TrustedUserCAKeys`. Conn3x runs `ssh-keygen -s` on the host that holds the CA key, so the CA key stays where it is: it isn't read, copied or put in state.

## Example usage

A host certificate for a host that holds the host CA, valid for a year and signed again when four weeks are left:

```hcl
step "host_cert" {
  ssh_certificate {
    type             = "host"
    signing_key_path = "/etc/ssh/host_ca"
    public_key_path  = "/etc/ssh/ssh_host_ed25519_key.pub"
    principals       = ["web1", "web1.example.com"]
    identifier       = "web1"
    valid_to         = "+52w"
    renew_before     = "4w"
  }
}
```

The certificate goes beside the key, at `/etc/ssh/ssh_host_ed25519_key-cert.pub`, where `ssh-keygen` would put it.

A user certificate for a `deploy` account that may only log in from the office network, with a terminal and nothing else, and the sshd setting that trusts the user CA. The CA host signs the key's `public_key` into a directory only root writes to, and a `file` step gives `deploy` its copy. Signing straight into `/home/deploy/.ssh` wouldn't work: Conn3x would sign as `deploy`, who owns that directory and can't read root's CA key.

```hcl
step "deploy_key" {
  ssh_keypair {
    path  = "/home/deploy/.ssh/id_ed25519"
    owner = "deploy"
  }
}

step "deploy_cert" {
  ssh_certificate {
    type             = "user"
    signing_key_path = "/etc/ssh/user_ca"
    public_key       = conn3x_ssh_keypair.docs__deploy_key[each.key].public_key
    path             = "/var/lib/ssh-ca/deploy-cert.pub"
    principals       = ["deploy"]
    identifier       = "deploy@web1"
    valid_from       = "-5m"
    valid_to         = "+4w"
    renew_before     = "1w"
    options          = ["clear", "permit-pty", "source-address=10.0.0.0/8"]
  }
}

step "install_deploy_cert" {
  file {
    path    = "/home/deploy/.ssh/id_ed25519-cert.pub"
    content = "${conn3x_ssh_certificate.docs__deploy_cert[each.key].certificate}\n"
    owner   = "deploy"
  }
}

step "trust_user_ca" {
  line {
    path   = "/etc/ssh/sshd_config"
    regexp = "^TrustedUserCAKeys "
    line   = "TrustedUserCAKeys /etc/ssh/user_ca.pub"
  }
}
```

The usual shape is a fleet and one CA host. Each web host's key is read with an `ssh_keypair` step, the CA host signs it with `on`, and a `file` step puts the certificate back on the host it's for. A `line` step then points sshd at it, and a handler reloads sshd:

```hcl
circuit "fleet" {
  hosts = {
    ca   = "203.0.113.5"
    web1 = "203.0.113.10"
    web2 = "203.0.113.11"
  }

  ssh {
    user = "root"
  }

  step "host_key" {
    when = each.key != "ca"
    ssh_keypair {
      path = "/etc/ssh/ssh_host_ed25519_key"
    }
  }

  step "host_cert" {
    when = each.key != "ca"
    on   = "ca"
    ssh_certificate {
      type             = "host"
      signing_key_path = "/etc/ssh/host_ca"
      public_key       = conn3x_ssh_keypair.fleet__host_key[each.key].public_key
      path             = "/var/lib/ssh-ca/${each.key}-cert.pub"
      principals       = [each.key, "${each.key}.example.com"]
      identifier       = each.key
      valid_to         = "+52w"
      renew_before     = "4w"
    }
  }

  step "install_cert" {
    when = each.key != "ca"
    file {
      path    = "/etc/ssh/ssh_host_ed25519_key-cert.pub"
      content = "${conn3x_ssh_certificate.fleet__host_cert[each.key].certificate}\n"
    }
  }

  step "use_cert" {
    when = each.key != "ca"
    line {
      path   = "/etc/ssh/sshd_config"
      regexp = "^HostCertificate "
      line   = "HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub"
    }
    notify = [handler.reload_sshd]
  }

  handler "reload_sshd" {
    service {
      name   = "sshd"
      action = "reload"
    }
  }
}
```

`ca_public_key` holds the CA's public half. Put it in your clients' `known_hosts` as `@cert-authority *.example.com <ca_public_key>`, or in the file `TrustedUserCAKeys` names.
<!-- reference -->
## How it works

**Reading.** On every plan, Conn3x reads the certificate at `path` and parses it itself, rather than reading `ssh-keygen -L`, which prints times in the host's time zone. Only a certificate goes into state, as `certificate`: any other file there is left out. It asks `ssh-keygen -y` for the public half of the CA key, which prints nothing secret, and reads the key at `public_key_path`. `in_sync` is true when the certificate:

- is for the key to sign, and signed by the CA key at `signing_key_path`, with a signature that verifies against that key's public half;
- has the `type`, `identifier`, `serial` and `principals` asked for, the principals in any order;
- has the critical options and extensions `options` gives, worked out as `ssh-keygen` does;
- starts and ends when `valid_from` and `valid_to` say, for a date, `always` or `forever`;
- has more than `renew_before` left, for a `valid_to` relative to signing;
- has the file mode, owner and group asked for.

Any change to the settings plans a new signature, and so does a new key at `public_key_path` or a new CA key.

**Times.** `valid_from` and `valid_to` take `ssh-keygen -V`'s forms. A date is `YYYYMMDD`, `YYYYMMDDHHMM` or `YYYYMMDDHHMMSS`, always in UTC: `ssh-keygen` runs with `TZ=UTC`, so the host's time zone can't move it. A time relative to signing, such as `+52w` or `-5m`, is a number with `s`, `m`, `h`, `d` or `w` after it, and several can follow each other, as in `+1h30m`. A relative time can't be checked against the certificate, since it moves with every plan, so only `renew_before` and the certificate ending bring a new signature. Both are judged by the host's clock, read with `date -u` alongside the certificate, so a controller whose clock is off doesn't renew too early or too late. A host clock before 2020, or a day or more from the controller's, is taken as wrong, and the controller's is used instead. `renew_before` needs a relative `valid_to`: signing again with a fixed end gives the same end. Without `renew_before`, a certificate with a relative end is signed again once it has ended.

**Who signs.** As in every step, a path below a directory another user owns, such as a home directory, is acted on as that user, so they can't use Conn3x's root to reach elsewhere. For this step that means the read and the signing run as that user, and they can't read a root CA key. Keep `path` and `public_key_path` where only root can write, such as `/var/lib/ssh-ca`, and copy the certificate on with a `file` step, as the user example does. The step names the cause when it happens.

**Signing.** Conn3x checks the CA key first and refuses to sign when:

- there's no file at `signing_key_path`;
- the user signing can't read it;
- its mode lets anyone but its owner read or write it, such as `0640`, judged on the key itself when `signing_key_path` is a link: `ssh-keygen` refuses that only when the key's owner signs, and a root login would sign with it anyway;
- `ssh-keygen` can't read it without a passphrase.

Missing directories above `path` are made `0755`, as a `file` step makes them, since a certificate is public. The key to sign is written to a directory only the signing user can read, beside `path`. A link at `path` is refused, rather than written through. With `public_key`, the key goes there from Conn3x on stdin, never on a command line. `ssh-keygen -s` writes the certificate there, and it's moved into place. Conn3x then reads it back and fails the step if it isn't the certificate asked for. Every apply signs anew, since the plan only plans one when something changed.

**Options.** A user certificate starts with every `permit-` extension, as `ssh-keygen` gives it, and `options` change that in order: `clear` takes away the extensions and `verify-required`, but not `force-command` or `source-address`. Option names are matched without regard to case, as `ssh-keygen` does. A host certificate takes no options, so the step refuses them.

**The host needs `ssh-keygen`**, from the `openssh-client` package on Debian and Ubuntu, `openssh` on Rocky Linux and Fedora, or `openssh-keygen` on Alpine.

## Removal

`on_remove = "forget"`, the default, leaves the certificate. `on_remove = "delete"` removes the file. Removing a certificate doesn't revoke it: a copy elsewhere stays valid until it ends. Use a short `valid_to`, or a `RevokedKeys` list naming its `serial`.

## From Ansible

`conn3x convert ansible` turns `community.crypto.openssh_cert` tasks into `ssh_certificate` steps, with `signing_key` as `signing_key_path`, `public_key` as `public_key_path`, `serial_number` as `serial`, and `type`, `path`, `principals`, `identifier`, `options`, `owner`, `group` and `mode` as they are. Dates such as `2027-01-01` or `2027-01-01T12:00:00` become `20270101` or `20270101120000`, both UTC in Ansible too. A `valid_at` of `+2w` with a relative `valid_to` becomes `renew_before = "2w"`: Ansible signs again when the certificate wouldn't be valid then. `ignore_timestamps` has nothing to change, since the step never compares a relative time. A task stays a TODO, with the reason, when it lacks `signing_key`, `public_key`, `path`, `valid_from` or `valid_to`, all of which Ansible requires, when it sets `state: absent`, `force`, a `regenerate` other than `partial_idempotence` or `full_idempotence`, `use_agent`, `pkcs11_provider`, a `signature_algorithm` other than `rsa-sha2-512`, any other `valid_at`, a `valid_to` in the past, or anything the step itself refuses, such as a relative `signing_key`, a `path` that is the key, a `valid_at` as long as `valid_to`, or an option it doesn't sign.
