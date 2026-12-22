# circuit-defined

A [Conn3x](https://conn3x.org) circuit converted from the Ansible role `defined` by `conn3x convert ansible -role`.

2 things still need you. Each is marked `TODO(convert)` in `main.circuit.hcl`, with the reason.

## Usage

```hcl
module "defined" {
  source = "./circuit-defined"

  hosts = {
    web1 = "203.0.113.10"
  }

  ssh_private_key_file = "~/.ssh/id_ed25519"

  # Values the role withholds, secrets or ones free text such as a command line or a template reads; set them yourself.
  defined_label = var.defined_label
}
```

Then run `conn3x init` and `conn3x apply`.

## Variables

`hosts` and the `ssh_` variables say where to log in and how; see `variables.tf`. The rest are the role's defaults:

| Name | Default |
| --- | --- |
| `defined_dir` | `"/etc"` |
| `defined_label` | (withheld: set it yourself) |

OpenTofu stores every string in Unicode NFC, so a value you pass with `e` followed by U+0301 reaches the host as `é`, U+00E9, where Ansible writes it as given.
