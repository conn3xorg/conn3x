# circuit-famfact

A [Conn3x](https://conn3x.org) circuit converted from the Ansible role `famfact` by `conn3x convert ansible -role`.

Every task converted.

## Usage

```hcl
module "famfact" {
  source = "./circuit-famfact"

  hosts = {
    web1 = "203.0.113.10"
  }

  ssh_private_key_file = "~/.ssh/id_ed25519"
}
```

Then run `conn3x init` and `conn3x apply`.

## Variables

`hosts` and the `ssh_` variables say where to log in and how; see `variables.tf`. The rest are the role's defaults:

| Name | Default |
| --- | --- |
| `famfact_enabled` | `true` |

OpenTofu stores every string in Unicode NFC, so a value you pass with `e` followed by U+0301 reaches the host as `é`, U+00E9, where Ansible writes it as given.

These take each host's OS family's value from the role's `vars/` unless you set them:

| Name | Debian and Ubuntu | Red Hat family |
| --- | --- | --- |
| `famfact_file` | `20-famfact.conf` | `50-famfact.conf` |
