**Tested on a loop device in a Rocky Linux 10 container, not yet on a VM or through a reboot.** The e2e test formats the device, opens it, mounts an ext4 file system on it, plans again with no changes, closes it, removes the step, and checks that a device holding ext4 is refused. The passphrase came from an ephemeral variable and never reached state. See [maturity](/reference/maturity).

Use `luks_device` to encrypt a data disk at rest, the item most compliance checklists ask for first. It formats an empty disk as LUKS, opens it as `/dev/mapper/<name>`, and can keep the line in `/etc/crypttab` that opens it at boot. Put `filesystem` and `mount` steps on the `/dev/mapper` device after it.

What it won't do matters as much. It never formats a disk that holds something unless you set `force`, never formats over a LUKS header that works, never erases a header, and never adds or removes a key slot.

## Example usage

Encrypt `/dev/sdb` with a key file already on the host, open it at boot, and mount it:

```hcl
step "tools" {
  package {
    name = "cryptsetup"
  }
}

step "data_luks" {
  luks_device {
    device   = "/dev/sdb"
    name     = "data"
    state    = "opened"
    key_file = "/root/luks/data.key"
    crypttab = true
  }
}

step "data_fs" {
  filesystem {
    device = "/dev/mapper/data"
    type   = "xfs"
  }
}

step "data" {
  mount {
    path   = "/srv/data"
    src    = "/dev/mapper/data"
    fstype = "xfs"
  }
}
```

Or with a passphrase. With `crypttab = true` the line would say `none`, and the host would stop at boot to ask for it, so a headless server is better off without it, as here:

```hcl
step "vault_luks" {
  luks_device {
    device        = "/dev/disk/by-id/virtio-vault"
    name          = "vault"
    state         = "opened"
    passphrase_wo = "use an ephemeral variable here"
  }
}
```

In a real configuration, set `passphrase_wo` from a variable with `ephemeral = true`, as [Secrets in files](/concepts#secrets-in-files) shows.
<!-- reference -->
## How it works

**Reading.** Every plan runs `cryptsetup isLuks` on `device`, counts its key slots with `cryptsetup luksDump`, lists what's open on it with `lsblk`, and asks `cryptsetup status` which device `/dev/mapper/<name>` is open on, if any. On a device that isn't LUKS it asks `blkid -p` and `wipefs` what it holds. With `crypttab` set, it reads the lines for `name` in `/etc/crypttab`. `in_sync` is true when the device is LUKS with at least one key slot, open on `device` for `"opened"` or open under no name at all for `"closed"`, and `/etc/crypttab` matches. A LUKS header with no key slot, which a format that stopped part-way leaves, is never in sync. Nothing the read runs gets the key.

**Tools that fail.** The host needs `cryptsetup`, util-linux's `blkid`, `wipefs`, `lsblk`, `blockdev` and `flock`, and `awk` and `dd`. BusyBox's `blkid` ignores the options the step needs and answers nothing, which would read as an empty disk, so a `blkid` that isn't util-linux's is refused. Any tool that fails fails the read or the apply: `blkid` finding nothing (exit status 2) is the only empty answer it takes, and a `luksDump` that fails is never read as no key slots. A UUID from the header that isn't a UUID, or a value with a newline in it, fails the read too. So does a device that isn't LUKS and holds signatures that disagree, where `blkid` exits 8: every plan, and removing the step, fail until you clean it by hand, with `wipefs` once you know which signature is stale.

**Formatting.** A device that isn't LUKS is formatted with `cryptsetup luksFormat --type luks2`, whatever `state` says. The checks run in the same script, right before it, on the device the path resolves to then. The first and last MiB of the device, and the first MiB of each partition on it, must read in full, with `dd` and direct I/O where it can, counting the bytes that come back, since a device that can't be read would show no signature and look empty. Only those are read: an unreadable sector elsewhere, where a signature might sit, isn't found. The device must not be mounted, and nothing may be open or mounted on it or its partitions, even with `force`. Every partition `lsblk` lists on it is checked too: one with a working LUKS header, or a LUKS signature `cryptsetup` can't read, stops the apply even with `force`, and the error names it, since `/dev/sdb` where you meant `/dev/sdb1` is an easy typo. If a check on a partition fails, the apply stops. So does a partition table the kernel lists no partitions for, as on a loop device attached without `-P` or a dm or multipath device without kpartx maps, even with `force`, since its partitions can't be checked: have the kernel read the table, with `partprobe`, `kpartx` or `losetup -P`, or wipe it by hand if it's empty. With `force`, the table on the disk, as `partx` reads it, must also list the same partitions, by number and start, as the kernel does, so one added to the table without the kernel reading it again, which no check could see, stops the apply too; run `partprobe` and apply again. That needs `partx`, from util-linux, and partitions the kernel numbers: the dm maps `kpartx` makes aren't, so a disk partitioned that way can't be formatted with `force`. A device with a working LUKS header is never formatted, even with `force`; if the key doesn't open it, fix the key. Neither is one where `blkid` or `wipefs` sees a LUKS signature that `cryptsetup` can't read: the header may be damaged but repairable. Anything `blkid` or `wipefs` finds, such as a file system, a partition table, or a LUKS header with no key slot, stops the apply and is named in the error. With `force = true`, the device is formatted over it, and every plan warns that the step can destroy data. Take `force` off once the change is applied.

"Holds something" means a signature `blkid` or `wipefs` knows. Some data has none: the data part of a LUKS volume whose header is kept on another device, a plain dm-crypt volume, or a raw volume a database writes to directly. The step reads any of those as empty and formats it. Point `device` only at a disk you mean to encrypt.

**Opening and closing.** `"opened"` runs `cryptsetup open --type luks`. A key that opens no slot fails the apply and leaves nothing open, so the next plan shows the same change. If `/dev/mapper/<name>` is already open on another device, the apply stops and leaves it alone, and so does a device already open under another name, for `"opened"` and `"closed"`: close that by hand, or set `name` to it. Only a mapping right on the device counts; one nested on the mapping, or on a partition, doesn't. `"closed"` runs `cryptsetup close`, which fails while a file system on it is mounted.

**The key.** Set `key_file` or `passphrase_wo`. `key_file` is a path on the host, passed as `--key-file`; cryptsetup uses every byte in it. It must be a regular file that isn't empty, checked before every format, open and key check. `passphrase_wo` reaches cryptsetup only on standard input, with `--key-file=-`, so it's never in a command line, where `ps` shows it, and it's never in state, the plan or an error. Nothing records it, not even a hash: a new passphrase alone plans no change, since the step never changes a key slot. It must not hold a newline, which a passphrase typed at boot can't, or be longer than 512 bytes, the most `cryptsetup` takes when one is typed.

**With `become` through sudo, check the host's sudoers.** If `log_input` or `log_stdin` is set for the account Conn3x logs in as, by a `Defaults` line or a `LOG_INPUT` tag, sudo records the standard input of every command it runs, so the passphrase ends up in that I/O log. sudoers can set this per user, per command or per host, so Conn3x can't reliably tell from outside and doesn't check. Turn it off for that account, or log in as root. `doas` has no I/O logging, so it doesn't have this problem.

**`/etc/crypttab`.** With `crypttab = true`, the step keeps one line for `name`: `<name> UUID=<LUKS UUID> <key_file, or none> luks`. The UUID is the header's, so the disk opens at boot even if it comes up under another name. A line for `name` on this device, by `UUID=`, `/dev/disk/by-uuid/` or `device`, is rewritten in place, and keeps its options, such as `nofail`, `_netdev` or `tpm2-device=auto`, and any fields after them; `luks` is added to them if it's missing. Other lines for `name` on this device are taken out. A line for `name` on another device stops the apply, since two lines can't share a name. That's checked before anything else changes, and so are a `/etc/crypttab` that's a symbolic link and a host without `flock`, either of which would stop the write. When the device is about to be formatted, which gives it a new UUID, a line for `name` by a `UUID=` isn't this device's, so a blank disk put in place of an old one stops before it's formatted, with nothing changed. Take the old line out by hand and apply again. Every other line stays as it is. The UUID is written as the header has it, in whatever case. Before it names `key_file` in a line, the step checks the key opens the header with `cryptsetup open --test-passphrase`, so a wrong key file never stops a boot.

`crypttab = false` takes out the lines for `name` on this device, and leaves a line for `name` on any other device; unset leaves the file alone.

Each write takes a lock, `/run/conn3x-crypttab.lock`, so two steps on one host take turns, and writes only if the file is still what the step read: if something else changed it in between, the step reads it again and retries, up to 32 times, after a short random wait each time. The new file is written next to the old one and renamed over it, keeping its owner and mode, or as `0644` root when it's new. A `/etc/crypttab` that's a symbolic link is refused, and the write checks again just before the rename.

A line with `none` asks for the passphrase at boot, and a headless host waits at the prompt. Set `opts = "nofail"` on the `mount` step for it, so the host boots without it, and let this step open it once the host is up.

**Rules.** `device` must be a path under `/dev`. `name` is letters, digits and `_ . + -`, not starting with `-`. `key_file` is an absolute path of letters, digits and `_ . + @ = , / -`: no spaces or colons, which `/etc/crypttab` reads as separators. The host needs `cryptsetup` and root.

**Changes.** Changing `device` or `name` replaces the step: the old one closes its device, and the new one opens. Changing `state`, `key_file` or `crypttab` updates it in place.

## Removal

When you delete a `luks_device` step, Conn3x closes `/dev/mapper/<name>` if it's open on `device`, and with `crypttab = true` takes out the lines for `name` on this device, as `crypttab = false` does. If a line for `name` is left after that, removing the step fails and names it, rather than leave a line the next boot waits on. That happens when another disk took `device`'s path, as `/dev/sdX` names shift after a disk is pulled, or when the line is another disk's. If the line was this step's, take it out by hand and remove the step again. If it's another disk's, keep it, and drop the step from state with `conn3x state rm` instead.

The step keeps the header's UUID in state as `uuid`, so it finds its line even after the disk is gone, the usual order when a dead disk is pulled and its step deleted after. A line for `name` by `device`'s path is found without it. If the disk can't be read and state has no UUID, as with state from before `uuid` existed that wasn't refreshed while the disk was there, a line for `name` that isn't by `device`'s path is left over in the same way, and removing the step fails and names it. The header and the data stay. There's no `on_remove`, since nothing the step does on removal destroys data. Unmount any file system on the device first, or the close fails.

## From Ansible

`conn3x convert ansible` turns `community.crypto.luks_device` tasks into `luks_device` steps: `device`, `name` and `state` carry over, and `keyfile` becomes `key_file`. A task with `passphrase` converts with a TODO to set `passphrase_wo` from an ephemeral variable. Its value is never copied. A task with `state: absent`, which erases the header, a task without `name`, and one that adds or removes keys stay for review.
