Use `windows_dns_client` to point a Windows host at the DNS servers it should ask, such as a domain controller before the host joins its domain.

## Example usage

```hcl
step "dns_on_the_dc" {
  windows_dns_client {
    servers = ["10.0.0.4"]
  }
}
```

```hcl
step "dns_two_servers" {
  windows_dns_client {
    interface = "Ethernet 2"
    servers   = ["10.0.0.4", "10.0.0.5"]
  }
}
```

Point a member server at its domain controllers, then join the domain with [`windows_domain_membership`](windows_domain_membership.md). The DNS step comes first, since that's how the host finds the domain, and a [`windows_reboot`](windows_reboot.md) step after the join finishes it:

```hcl
step "dns_for_join" {
  windows_dns_client {
    servers = ["10.0.0.4", "10.0.0.5"]
  }
}

step "join" {
  windows_domain_membership {
    domain      = "lab.example.com"
    username    = "LAB\\joiner"
    password_wo = "use an ephemeral variable here"
  }
}

step "reboot_after_join" {
  windows_reboot {
    only_if_pending = true
  }
}
```

IPv4 and IPv6 servers on one interface. Each family keeps its own order:

```hcl
step "dual_stack_dns" {
  windows_dns_client {
    interface = "Ethernet"
    servers   = ["10.0.0.4", "fd00:10::4", "10.0.0.5", "fd00:10::5"]
  }
}
```
<!-- reference -->
## How it works

With no `interface`, Conn3x uses the interface that holds the IPv4 default route, the one with the lowest route and interface metric, as Windows chooses. On a tie it takes the lowest interface index. That matters on Azure: with accelerated networking a VM shows two adapters that are up, and only one of them carries DNS settings.

Order counts, so a list in a different order is drift. Unspecified, broadcast and multicast addresses are refused. Only the address families you list are managed. Give IPv4 servers alone, and the IPv6 ones stay as Windows has them.

**Reading.** On every plan, Conn3x reads the interface's servers with `Get-DnsClientServerAddress`, IPv4 and IPv6 apart. `in_sync` is true when, for each family your list has, the host's servers are the same addresses in the same order. A named interface that isn't there, or a host with no IPv4 default route when `interface` is unset, puts the step out of sync.

**Applying.** Conn3x runs `Set-DnsClientServerAddress` on the interface's index with the whole list, then reads the servers again and fails if they don't match. A list that already matches changes nothing.

The servers take effect at once, without a reboot. On Azure, pointing the guest at a domain controller this way doesn't disturb the Azure agent. Setting the virtual network's DNS servers instead also works, but a running VM picks them up only after `ipconfig /renew` or a reboot.

**Addresses.** Each server is a plain IPv4 or IPv6 address, such as `10.0.0.4` or `fd00:10::4`. A zone (`fe80::1%3`), an IPv4 address written in IPv6 form (`::ffff:10.0.0.4`) and an address listed twice are refused by `conn3x validate`, as are `0.0.0.0`, `::`, `255.255.255.255` and multicast addresses.

**Interface names.** `interface` is the alias `Get-NetAdapter` shows, such as `Ethernet` or `Ethernet 2`. It can't hold `* ? [ ]` or a backtick, which Windows would read as a wildcard, or start or end with a space. Changing only its case is an update to the same step; any other change is a step for another interface, and the old one keeps its servers.

## Errors

- `no network interface named Ethernet 3`: at apply, `interface` doesn't match an alias on the host.
- `no interface has an IPv4 default route; name one with interface`: with `interface` unset, Conn3x can't tell which interface you mean.
- `server "10.0.0.4%eth0" must be a plain IPv4 or IPv6 address, such as 10.0.0.4`
- `server 224.0.0.1 can't be a DNS server: it's unspecified, broadcast or multicast`
- `the DNS servers on Ethernet don't match what was set: IPv4 [...], IPv6 [...]`: the read after the change found other servers, and the message shows what's there.

## Removal

Deleting a `windows_dns_client` step leaves the servers as they are.

## From Ansible

`conn3x convert ansible` turns `ansible.windows.win_dns_client` tasks into `windows_dns_client` steps, with `adapter_names` as `interface` and `dns_servers`, or the older `ipv4_addresses`, as `servers`. A task that names several adapters, or one with a wildcard, stays a TODO: give each interface its own step, or leave `interface` unset for the one with the default route. A task with no servers, which resets the interface to DHCP, stays a TODO too, since this step doesn't do that.
