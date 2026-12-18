Use `tls_locally_signed_cert` when your own CA signs a host's certificate and the CA lives on that host: a small lab CA, mutual TLS between services on one box, a database that wants client certificates from an issuer it knows. Conn3x signs a request that's already there with the host's `openssl`, so neither the CA key nor the server key leaves the host, and neither reaches state.

## Example usage

A CA, a server key and a request for it, and the certificate the CA signs, valid for 90 days and renewed when 30 are left:

```hcl
step "ca_key" {
  tls_private_key {
    path = "/etc/pki/internal-ca/ca.key"
    type = "ecdsa"
  }
}

step "ca_cert" {
  tls_self_signed_cert {
    path              = "/etc/pki/internal-ca/ca.crt"
    key_path          = "/etc/pki/internal-ca/ca.key"
    common_name       = "Internal CA"
    is_ca_certificate = true
    days              = 3650
  }
}

step "web_key" {
  tls_private_key {
    path = "/etc/pki/tls/private/web.key"
  }
}

step "web_csr" {
  tls_csr {
    path         = "/etc/pki/tls/web.csr"
    key_path     = "/etc/pki/tls/private/web.key"
    common_name  = "web1.internal.example"
    dns_names    = ["web1.internal.example", "web.internal.example"]
    ip_addresses = ["10.0.0.5"]
  }
}

step "web_cert" {
  tls_locally_signed_cert {
    path         = "/etc/pki/tls/certs/web.crt"
    csr_path     = "/etc/pki/tls/web.csr"
    ca_cert_path = "/etc/pki/internal-ca/ca.crt"
    ca_key_path  = "/etc/pki/internal-ca/ca.key"
    days         = 90
  }
}
```

Clients trust the CA, not each certificate, so hand them the `ca_cert` step's `cert_pem` once and every certificate this CA signs afterwards just works.

This step signs on the host that holds the CA. Signing on one host for a certificate used on another, where the CA usually lives somewhere else, is out of scope for now; delegated steps and `fetch` may cover it later.
<!-- reference -->
## How it works

**Reading.** On every plan, Conn3x reads the certificate, the request at `csr_path` and the CA certificate at `ca_cert_path`, and parses them itself. It only checks the CA key's mode; it never opens the key. `in_sync` is true when the certificate:
- is for the request's key, with its subject and subject alternative names, byte for byte;
- is a server and client certificate, not a CA, with the uses below;
- names the CA certificate as its issuer, and its signature verifies against that certificate, so a certificate changed by hand, or one from a CA that has since been replaced, is signed again;
- has more than `renew_before_days` left, by the host's clock, unless that clock is a day or more from the controller's;
- has the file mode, owner and group asked for.

Changing `days` doesn't sign a new certificate by itself: the new validity applies from the next one, when the certificate is renewed or signed again for another reason. [`tls_self_signed_cert`](/modules/tls_self_signed_cert) works the same way.

When the request changes, such as a `tls_csr` step with new `dns_names`, the certificate was planned before it, so the next plan finds it's for the old request and signs a new one. The same goes for a new CA.

**Applying.** `openssl x509 -req` signs the request with `-CA` and `-CAkey`: the very request Conn3x read and checked, sent over the connection with the extensions file, so a request file that changes in between can't be signed instead. Conn3x names the CA key's path to `openssl` and nothing more: the key never appears in a command line, in state, in a log or in an error. The certificate gets:
- a random 128-bit serial number;
- `CA:FALSE`, the `digitalSignature` and `keyEncipherment` key uses and the `serverAuth` and `clientAuth` extended uses, as [`tls_self_signed_cert`](/modules/tls_self_signed_cert) gives a server certificate;
- the request's subject alternative names, copied through an extensions file, which works on OpenSSL 1.1.1 and 3 alike.

Other extensions the request asks for, such as `CA:TRUE`, aren't copied, so a request can't make itself a CA. Signing happens in a directory only the signer can read, beside `path`, and the certificate is then moved into place. A link at `path` is refused. If only the mode, owner or group is wrong, the certificate is kept and only those change.

**The CA key** must be unencrypted, and readable by its owner only. A key that its group or others can read is refused before anything is signed, and so is one `openssl` can't use without a passphrase. Conn3x signs as the user who owns a directory on the way to `path`, so keep `path` somewhere only root can write, such as `/etc/pki/tls/certs`.

**The host needs `openssl`** 1.1.1 or newer.

## Removal

When you delete a `tls_locally_signed_cert` step, `on_remove` decides what happens on the host. The default, `"forget"`, leaves the certificate. `"delete"` removes the file.

## From Ansible

This is `community.crypto.x509_certificate` with `provider: ownca`. `conn3x convert ansible` turns `ownca_path` into `ca_cert_path` and `ownca_privatekey_path` into `ca_key_path`. Ansible's validity defaults to `+3650d`, so a task without `ownca_not_after` gets `days = 3650`, and `+Nd` becomes `days = N`. A task stays a TODO, with the reason, when it sets a CA key passphrase, `force`, an `ownca_not_before` other than now, a digest other than `sha256`, a version other than 3, or key identifiers turned off. The passphrase is left out of the TODO.
