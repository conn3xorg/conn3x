Use `selinux_boolean` to turn an SELinux boolean on or off, now and across reboots. Booleans switch optional parts of the SELinux policy, such as letting a web server make network connections. They apply on hosts with SELinux enabled, which in practice means the Red Hat family.

## Example usage

Let the web server connect to a backend over the network:

```hcl
step "httpd_network" {
  selinux_boolean {
    name  = "httpd_can_network_connect"
    value = true
  }
}
```

Set several booleans, one instance per boolean and host:

```hcl
step "booleans" {
  for_each = {
    httpd_can_network_connect_db = true
    httpd_enable_homedirs        = false
  }
  selinux_boolean {
    name  = item.key
    value = item.value
  }
}
```

A reverse proxy is the usual reason to touch a boolean: `httpd_can_network_connect` is what lets nginx, running as a web server under SELinux, open connections to the app behind it. Set the boolean in the same circuit that installs the proxy, before the service starts:

```hcl
step "nginx" {
  package {
    name = "nginx"
  }
}

step "proxy" {
  selinux_boolean {
    name  = "httpd_can_network_connect"
    value = true
  }
}

step "nginx_running" {
  service {
    name    = "nginx"
    state   = "started"
    enabled = true
  }
}
```
<!-- reference -->
## How it works

**Reading.** On every plan, Conn3x reads the boolean's current value from `/sys/fs/selinux/booleans`. `in_sync` is true when it matches `value`. If SELinux isn't enabled on the host, the step fails.

**What the plan compares.** The booleans file holds two values, the current one and the pending one. Conn3x compares the current value. If someone runs `setsebool` by hand, with or without `-P`, the running value changes and the next plan shows the step out of sync and sets it back. Conn3x doesn't read the saved policy value; `setsebool -P` writes it each time the step applies.

**Applying.** Conn3x runs `setsebool -P`, which sets the running value and writes it to the policy, so it holds across reboots.

**Idempotence.** Once the running value matches, a plan shows no changes and the apply runs nothing.

**Changes.** Changing `value` updates the boolean in place. Changing `name` replaces the step; the old boolean keeps its value.

## Common errors

- `"httpd-can" is not an SELinux boolean name`: names are letters, digits and `_` only. `conn3x validate` catches this before anything connects, because the name goes into a path on the host.
- `SELinux is not enabled on this host`: there's no `/sys/fs/selinux`, as on Debian and Ubuntu, or SELinux is disabled. Leave the step off those hosts with `when`.
- `cat: /sys/fs/selinux/booleans/<name>: No such file or directory`: the loaded policy has no boolean by that name. Check the spelling with `getsebool -a` on the host.

## Platforms

Tested on a Rocky Linux 10 droplet on DigitalOcean, where the plan sets `httpd_can_network_connect` and the test checks both the running value and the saved policy.

## Removal

A `selinux_boolean` step has no `on_remove`. When you delete it, Conn3x stops managing the boolean and leaves its value as it is.

## From Ansible

`conn3x convert ansible` turns `ansible.posix.seboolean` tasks into `selinux_boolean` steps, with `state` becoming `value`. A task without `persistent: true` stays a TODO, since Conn3x always makes the change persistent.
