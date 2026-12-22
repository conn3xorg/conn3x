# circuit-app

A [Conn3x](https://conn3x.org) circuit converted from the Ansible role `app` by `conn3x convert ansible -role`.

Every task converted.

## Usage

```hcl
module "app" {
  source = "./circuit-app"

  hosts = {
    web1 = "203.0.113.10"
  }

  ssh_private_key_file = "~/.ssh/id_ed25519"

  # Values the role withholds, secrets or ones free text such as a command line or a template reads; set them yourself.
  app_user = var.app_user
  app_port = var.app_port
  app_greeting = var.app_greeting
  app_dir = var.app_dir
}
```

Then run `conn3x init` and `conn3x apply`.

## Variables

`hosts` and the `ssh_` variables say where to log in and how; see `variables.tf`. The rest are the role's defaults:

| Name | Default |
| --- | --- |
| `app_package` | `"tree"` |
| `app_user` | (withheld: set it yourself) |
| `app_port` | (withheld: set it yourself) |
| `app_greeting` | (withheld: set it yourself) |
| `app_dir` | (withheld: set it yourself) |

OpenTofu stores every string in Unicode NFC, so a value you pass with `e` followed by U+0301 reaches the host as `é`, U+00E9, where Ansible writes it as given.
