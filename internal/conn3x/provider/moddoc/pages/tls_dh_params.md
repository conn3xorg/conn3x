Use `tls_dh_params` to create Diffie-Hellman parameters for services such as nginx, Postfix, Dovecot and OpenVPN. Conn3x runs the host's `openssl`; the parameters stay on the host.

```hcl
step "dh_params" {
  tls_dh_params {
    path  = "/etc/ssl/dh.pem"
    size  = 2048
    owner = "root"
    group = "ssl-cert"
    mode  = "0640"
  }
}
```

`size` defaults to 2048 bits. Generation at 4096 bits or larger can take several minutes.
When `mode` is unset, new files use `0644` and existing files keep their current mode.

Set `named_group` instead of `size` to write one of the RFC 7919 groups: `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144` or `ffdhe8192`. Nothing is generated, so even `ffdhe8192` is instant.

```hcl
step "dh_params" {
  tls_dh_params {
    path        = "/etc/ssl/dh.pem"
    named_group = "ffdhe3072"
  }
}
```

Prefer a named group unless you have a reason to want parameters of your own. The groups are public, vetted safe primes that clients already know, and they're what an OpenSSL 4.0 server picks anyway for clients that offer one, as **When the file is used** below explains. At 2048 bits and up, a generated file buys little over a named group of the same size, and at 4096 bits it costs minutes. `named_group` can't be set together with `size`, because the group fixes the size.

<!-- reference -->
## How it works

**Reading.** On each plan, Conn3x asks `openssl dhparam -in <path> -text` for the parameter size and reads the file's mode, owner and group. It also reads the parameters themselves. A file is the named group only if its encoding is exactly that group's p and g from RFC 7919, which are compiled into Conn3x; it doesn't trust any group name OpenSSL prints, and a copy of the group with extra fields isn't the group. A file OpenSSL cannot parse is out of sync and will be regenerated.

**Weak parameters.** Some valid files would still let a server make weak keys, and Conn3x treats them like a file OpenSSL can't parse, whatever `size` or `named_group` says: a classic file whose optional private-value length is under 224 bits (some OpenSSL releases honour it when making keys), and an X9.42 file whose q is under 224 bits or doesn't divide p - 1. Files from `openssl dhparam` carry no length, and OpenSSL 3's `genpkey` writes 225 bits for 2048-bit parameters, so both stay in sync. X9.42 files, such as those from `openssl dhparam -dsaparam`, are accepted for `size` when their q passes.

**What counts as a change.** With `named_group`, the file is in sync only if it is exactly that group, so a file of the same size with other parameters is replaced. With `size`, any valid parameters of that size that aren't weak are in sync, including a named group's: `size = 3072` accepts an `ffdhe3072` file, and switching from `named_group` to the matching `size` keeps the file.

**Applying.** Conn3x generates new parameters when the file is missing, invalid, weak or has another size. With `named_group`, Conn3x writes the group itself, in the classic PKCS#3 `-----BEGIN DH PARAMETERS-----` form that `openssl dhparam` writes and nginx, Postfix, Dovecot and OpenVPN read. The bytes are exactly what OpenSSL 3's `openssl genpkey -genparam -algorithm DH -pkeyopt group:<name>` writes, so the host's OpenSSL doesn't need to know the groups itself; OpenSSL 1.1.1, which doesn't, still reads the file. It writes them to a temporary file beside the destination, sets its mode and requested ownership, then renames it into place so readers never see a partial file. A valid file of the requested size is kept while metadata is corrected.

**The host needs `openssl`.** Add a `package` step for it first if the image doesn't have it.

**When the file is used.** A TLS 1.2 server uses these parameters for DHE key exchange. From OpenSSL 4.0, which Fedora 45 ships, a server answers a client that offers an RFC 7919 group, such as `ffdhe2048`, with that named group instead, so the file only serves clients that don't offer one. TLS 1.3 never uses it. A crypto policy can also refuse a small file outright: Fedora's `FUTURE` policy rejects anything under 3,072 bits.

## Removal

When you delete a `tls_dh_params` step, `on_remove` decides what happens on the host. The default, `"forget"`, leaves the file. `"delete"` removes it.

## From Ansible

`conn3x convert ansible` converts `community.crypto.openssl_dhparam` tasks. Ansible's 4096-bit default is written explicitly because this step defaults to 2048. Tasks with `force: true` stay for review because the step only regenerates when parameters are invalid or don't match the requested size.
Tasks with `backup: true` are sent for manual review because the step does not automatically keep a backup when replacing parameters. When Ansible omits `mode`, the converted step leaves the existing file's permissions unchanged.
