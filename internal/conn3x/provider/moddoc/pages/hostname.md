Use `hostname` to set a host's name, both in the running system and in `/etc/hostname`, so it holds across reboots. A host has one name, so a circuit needs only one `hostname` step.

## Example usage

Name every host after its key in the circuit's `hosts` map:

```hcl
step "hostname" {
  hostname {
    name = each.key
  }
}
```

Set a fully qualified name:

```hcl
step "fqdn" {
  hostname {
    name = "${each.key}.example.com"
  }
}
```

Set the name and make it resolve on the host itself, as some services expect at start-up. `hostname` leaves `/etc/hosts` alone, so a [`line`](line.md) step adds the entry:

```hcl
step "name" {
  hostname {
    name = "${each.key}.example.com"
  }
}

step "hosts_entry" {
  line {
    path   = "/etc/hosts"
    regexp = "^127\\.0\\.1\\.1\\s"
    line   = "127.0.1.1 ${each.key}.example.com ${each.key}"
  }
}
```
<!-- reference -->
## How it works

**Reading.** On every plan, Conn3x reads `/etc/hostname` and the running name from `uname -n`. `in_sync` is true only when both equal `name`.

**Applying.** Conn3x runs `hostnamectl set-hostname`, which sets the running name and writes `/etc/hostname`. It doesn't change `/etc/hosts`; manage that with a [`line`](/modules/line) step if you need the name to resolve locally.

**Changes and drift.** `name` is a setting, not part of the step's identity, so a new name plans an in-place update. If someone renames the host by hand, or changes only `/etc/hostname`, the next plan sees that one of the two no longer matches and plans the update that puts both back. Once both match, a plan shows no changes.

**Names.** `name` must be 1 to 64 characters, made of dot-separated labels of letters, digits and inner hyphens. Conn3x checks this before it connects to the host, so `web_1` fails `conn3x validate` with `hostname "web_1" may only use letters, digits and inner hyphens between dots`.

**What the host needs.** `hostnamectl`, which comes with systemd. In a container without systemd, `hostnamectl` fails and the apply fails with its message, prefixed `hostname <name>:`.

**Cloud images.** cloud-init may set the name again at boot. Set `preserve_hostname: true` in its configuration to stop that.

## Platforms

Tested on a Rocky Linux 10 droplet on DigitalOcean, where a plan creates the droplet and names it in one run. For Windows hosts, use [`windows_hostname`](windows_hostname.md). Network devices have their own: [`eos_hostname`](eos_hostname.md), [`ios_hostname`](ios_hostname.md), [`junos_hostname`](junos_hostname.md) and [`vyos_hostname`](vyos_hostname.md).

## Removal

A `hostname` step has no `on_remove`. When you delete it, Conn3x stops managing the name and leaves the host as it is.

## From Ansible

`conn3x convert ansible` turns `ansible.builtin.hostname` tasks into `hostname` steps. `use` is dropped, since Conn3x always uses `hostnamectl`.
