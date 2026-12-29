Use `timezone` to set a host's time zone by its IANA name, such as `Europe/Dublin` or `UTC`. A host has one time zone, so a circuit needs only one `timezone` step.

Log timestamps, cron schedules and `date` output all follow it. A fleet where half the hosts say `UTC` and half say `America/New_York` makes every incident timeline harder to read, which is why most circuits set it once, near the top.

## Example usage

Run every host on UTC:

```hcl
step "utc" {
  timezone {
    name = "UTC"
  }
}
```

Set a regional zone:

```hcl
step "dublin" {
  timezone {
    name = "Europe/Dublin"
  }
}
```

Minimal images sometimes ship without zone files. Install `tzdata` first, so the zone exists when the `timezone` step runs:

```hcl
step "tzdata" {
  package {
    name = "tzdata"
  }
}

step "clock" {
  timezone {
    name = "America/Argentina/Buenos_Aires"
  }
}
```
<!-- reference -->
## How it works

**Reading.** On every plan, Conn3x reads where `/etc/localtime` points and takes the zone name after `zoneinfo/`. `in_sync` is true when that equals `name`.

**Applying.** Conn3x first checks that `/usr/share/zoneinfo/<name>` exists, and fails with a hint to install the `tzdata` package if it doesn't. It then runs `timedatectl set-timezone`. Where that fails, as in a container without systemd, it links `/etc/localtime` to the zone file itself. If `/etc/timezone` exists, as on Debian and Ubuntu, Conn3x writes the zone name there too.

**Reboots.** The zone lives in `/etc/localtime`, so it holds across reboots.

**Changes and drift.** `name` is a setting, not part of the step's identity, so changing it plans an in-place update, not a replacement. If someone changes the zone on the host, the next plan reads the new link, sees it doesn't match, and plans the same update to put it back. Once the host has the zone, a plan shows no changes.

**Plain files.** Conn3x reads the zone from the `/etc/localtime` link. If `/etc/localtime` is a copied file rather than a link, there's no name to read, so the plan shows a change, and the apply makes it a link.

## Common errors

- `time zone "Europe Dublin" is not an IANA name such as Europe/Dublin or UTC`: `name` has a character a zone name can't have, such as a space. Zone names are letters, digits, `_`, `+` and `-`, in parts split by `/`. Conn3x checks this before it connects.
- `unknown time zone Mars/Olympus; is the tzdata package installed?`: the name has the right shape, but there's no file for it under `/usr/share/zoneinfo`. Check the spelling, which is case-sensitive, or add a `package` step for `tzdata` before this one.

## Platforms

Tested on Rocky Linux 10, Fedora 45, Ubuntu 24.04 and Debian 13. For Windows hosts, use [`windows_timezone`](windows_timezone.md).

## Removal

A `timezone` step has no `on_remove`. When you delete it, Conn3x stops managing the time zone and leaves the host as it is.

## From Ansible

`conn3x convert ansible` turns `community.general.timezone` tasks into `timezone` steps. A task that sets `hwclock` stays a TODO.
