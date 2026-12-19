# circuit-setfact

A [Conn3x](https://conn3x.org) circuit converted from the Ansible role `setfact` by `conn3x convert ansible -role`.

6 things still need you. Each is marked `TODO(convert)` in `main.circuit.hcl`, with the reason.

## Usage

```hcl
module "setfact" {
  source = "./circuit-setfact"

  hosts = {
    web1 = "203.0.113.10"
  }

  ssh_private_key_file = "~/.ssh/id_ed25519"

  # Secrets the role kept as defaults; set them yourself.
  setfact_marker = var.setfact_marker
}
```

Then run `conn3x init` and `conn3x apply`.

## Variables

`hosts` and the `ssh_` variables say where to log in and how; see `variables.tf`. The rest are the role's defaults:

| Name | Default |
| --- | --- |
| `setfact_marker` | (secret: set it yourself) |

OpenTofu stores every string in Unicode NFC, so a value you pass with `e` followed by U+0301 reaches the host as `é`, U+00E9, where Ansible writes it as given.
