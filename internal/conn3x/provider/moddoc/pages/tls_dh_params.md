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

<!-- reference -->
## How it works

**Reading.** On each plan, Conn3x asks `openssl dhparam -in <path> -noout -text` for the parameter size and reads the file's mode, owner and group. A file OpenSSL cannot parse is out of sync and will be regenerated.

**Applying.** Conn3x generates new parameters when the file is missing, invalid or has another size. It writes them to a temporary file beside the destination, sets its mode and requested ownership, then renames it into place so readers never see a partial file. A valid file of the requested size is kept while metadata is corrected.

**The host needs `openssl`.** Add a `package` step for it first if the image doesn't have it.

**When the file is used.** A TLS 1.2 server uses these parameters for DHE key exchange. From OpenSSL 4.0, which Fedora 45 ships, a server answers a client that offers an RFC 7919 group, such as `ffdhe2048`, with that named group instead, so the file only serves clients that don't offer one. TLS 1.3 never uses it. A crypto policy can also refuse a small file outright: Fedora's `FUTURE` policy rejects anything under 3,072 bits.

## Removal

When you delete a `tls_dh_params` step, `on_remove` decides what happens on the host. The default, `"forget"`, leaves the file. `"delete"` removes it.

## From Ansible

`conn3x convert ansible` converts `community.crypto.openssl_dhparam` tasks. Ansible's 4096-bit default is written explicitly because this step defaults to 2048. Tasks with `force: true` stay for review because the step only regenerates when parameters are invalid or don't match the requested size.
Tasks with `backup: true` are sent for manual review because the step does not automatically keep a backup when replacing parameters. When Ansible omits `mode`, the converted step leaves the existing file's permissions unchanged.
