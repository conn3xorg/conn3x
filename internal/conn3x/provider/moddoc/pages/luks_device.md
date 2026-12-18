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

Or with a passphrase. The `crypttab` line then says `none`, so the host asks for it at boot:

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

**Reading.** Every plan runs `cryptsetup isLuks` on `device`, counts its key slots with `cryptsetup luksDump`, and asks `cryptsetup status` which device `/dev/mapper/<name>` is open on, if any. With `crypttab` set, it reads the lines for `name` in `/etc/crypttab`. `in_sync` is true when the device is LUKS with at least one key slot, open on `device` for `"opened"` or not open on it for `"closed"`, and `/etc/crypttab` matches. A LUKS header with no key slot, which a format that stopped part-way leaves, is never in sync. Nothing the read runs gets the key.

**Formatting.** A device that isn't LUKS is formatted with `cryptsetup luksFormat --type luks2`, whatever `state` says. The checks run in the same script, right before it. The device must not be mounted, and nothing may be open or mounted on it or its partitions, even with `force`. A device with a working LUKS header is never formatted, even with `force`; if the key doesn't open it, fix the key. Anything `blkid` or `wipefs` finds, such as a file system, a partition table, or a LUKS header with no key slot, stops the apply and is named in the error. With `force = true`, the device is formatted over it, and every plan warns that the step can destroy data. Take `force` off once the change is applied.

**Opening and closing.** `"opened"` runs `cryptsetup open --type luks`. A key that opens no slot fails the apply and leaves nothing open, so the next plan shows the same change. If `/dev/mapper/<name>` is already open on another device, the apply stops and leaves it alone. `"closed"` runs `cryptsetup close`, which fails while a file system on it is mounted.

**The key.** Set `key_file` or `passphrase_wo`. `key_file` is a path on the host, passed as `--key-file`; cryptsetup uses every byte in it. `passphrase_wo` reaches cryptsetup only on standard input, with `--key-file=-`, so it's never in a command line, where `ps` shows it, and it's never in state, the plan or an error. Nothing records it, not even a hash: a new passphrase alone plans no change, since the step never changes a key slot. It must not hold a newline, which a passphrase typed at boot can't.

**`/etc/crypttab`.** With `crypttab = true`, the step keeps one line for `name`: `<name> UUID=<LUKS UUID> <key_file, or none> luks`. The UUID is the header's, so the disk opens at boot even if it comes up under another name. Other lines for `name` are taken out, and every other line stays as it is. `crypttab = false` takes out every line for `name`; unset leaves the file alone. The file is written to a temporary file and renamed over the old one, keeping its owner and mode, or as `0644` root when it's new. A `/etc/crypttab` that's a symbolic link is refused, and the write checks again just before the rename.

**Rules.** `device` must be a path under `/dev`. `name` is letters, digits and `_ . + -`, not starting with `-`. `key_file` is an absolute path of letters, digits and `_ . + @ = , / -`: no spaces or colons, which `/etc/crypttab` reads as separators. The host needs `cryptsetup` and root.

**Changes.** Changing `device` or `name` replaces the step: the old one closes its device, and the new one opens. Changing `state`, `key_file` or `crypttab` updates it in place.

## Removal

When you delete a `luks_device` step, Conn3x closes `/dev/mapper/<name>` if it's open on `device`, and takes the step's `/etc/crypttab` line out if `crypttab = true`. The header and the data stay. There's no `on_remove`, since nothing the step does on removal destroys data. Unmount any file system on the device first, or the close fails.

## From Ansible

`conn3x convert ansible` turns `community.crypto.luks_device` tasks into `luks_device` steps: `device`, `name` and `state` carry over, and `keyfile` becomes `key_file`. A task with `passphrase` converts with a TODO to set `passphrase_wo` from an ephemeral variable. Its value is never copied. A task with `state: absent`, which erases the header, a task without `name`, and one that adds or removes keys stay for review.
