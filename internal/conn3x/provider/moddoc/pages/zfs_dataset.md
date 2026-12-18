**Not yet run against a real pool in CI.** ZFS needs its kernel module, so the e2e test runs only when you point it at a host with `zfsutils-linux`, where it makes a file-backed pool of its own. See [maturity](/reference/maturity).

Use `zfs_dataset` for the work after the pool: one dataset per share, backup target or VM disk, each with its own `compression`, `recordsize`, `quota` and `mountpoint`. Each step is one file system or volume. It makes the dataset if it isn't there, sets the properties you name, and from then on shows a change whenever one of them drifts.

It won't make a pool, a missing parent, or a snapshot, and taking the step out of a circuit leaves the dataset and its data where they are. Destroying one takes `force`.

## Example usage

A share with lz4 compression and 1 MiB records, and a child for each team under it:

```hcl
step "zfs" {
  package {
    name = "zfsutils-linux"
  }
}

step "share" {
  zfs_dataset {
    name = "tank/share"
    properties = {
      compression = "lz4"
      recordsize  = "1M"
      mountpoint  = "/srv/share"
    }
  }
}

step "team" {
  for_each = { ops = "200G", dev = "500G" }
  zfs_dataset {
    name = "tank/share/${item.key}"
    properties = {
      quota               = item.value
      "com.example:owner" = item.key
    }
  }
}
```

A 32 GiB volume for a VM disk:

```hcl
step "vm_disk" {
  zfs_dataset {
    name    = "tank/vm/web1-root"
    type    = "volume"
    volsize = "32G"
    properties = {
      volblocksize = "16K"
    }
  }
}
```

An encrypted dataset that reads its key from a file already on the host:

```hcl
step "vault" {
  zfs_dataset {
    name = "tank/vault"
    properties = {
      encryption  = "on"
      keyformat   = "raw"
      keylocation = "file:///root/keys/vault.key"
    }
  }
}
```
<!-- reference -->
## How it works

**Reading.** Every plan runs `zfs get -H -p -o property,value,source all` on the dataset. Only the properties in `properties` are compared, and each one counts only when it's set on the dataset itself, with a source of `local`, or `received` from `zfs receive`. An inherited or default value is drift even when it's the same as the one you asked for, and the next apply sets it on the dataset. Properties you don't name are never compared, so changing a parent's `compression` doesn't show as drift on every child that inherits it.

Sizes compare in bytes, so `recordsize = "1M"` matches the `1048576` that `zfs get -p` prints, and `quota = "none"` matches its `0`. `encryption = "on"` matches whichever cipher zfs picked. Any other value must be written as `zfs get` prints it: if zfs stores `lz4` when you wrote `LZ4`, the apply sets it, reads it back, and fails with the value zfs reports, rather than showing a change on every plan.

**Failures.** The read is the only thing that decides whether to create, so it fails closed. zfs missing, the kernel module not loaded, a nonzero exit with any other message, and output it can't read all fail the plan. Only `cannot open '<name>': dataset does not exist`, word for word, reads as a dataset to make. zfs runs with `LC_ALL=C` so that message isn't translated. zfs says the same of a dataset in a pool that isn't imported, so the plan shows a create there too. The apply then fails on zfs's own error for the missing pool, and makes nothing; removing a step with `force` finds nothing to destroy and leaves the pool alone.

A name with a space in it is valid to zfs, but not to the step, so it can't manage a dataset under a parent whose name has one. The read also refuses an `inherited from` source naming such a dataset.

**Making it.** `zfs create`, with `-V` for a volume and `-o property=value` for each property, so the create-only ones are set from the start. A missing parent or pool is zfs's error: the step never passes `-p`, which would make parents the circuit doesn't describe.

**Changing it.** `zfs set property=value`, one property at a time. These can only be set when the dataset is made, and the step refuses to change them later instead of destroying and remaking the dataset: `casesensitivity`, `encryption`, `keyformat`, `normalization`, `pbkdf2iters`, `utf8only` and `volblocksize`. They're compared by value whatever their source. A dataset of the other `type` is refused too. A larger `volsize` grows a volume; a smaller one is refused, since shrinking a volume destroys whatever is past the new end. The size is read at plan time and set at apply, so if someone resizes the volume by hand in between, the step's `zfs set volsize` still runs and can undo it.

**Taking a property out.** A property you remove from `properties` keeps the value the host has, as other steps leave settings they no longer manage. The step doesn't run `zfs inherit`: that would change the dataset as a side effect of tidying a circuit, and for `mountpoint` or `quota` it moves or unlimits live data. Run it by hand if you want the parent's value back.

**Encryption keys.** Nothing the step runs can answer a prompt, and a key on a command line would show in `ps`, so `keylocation` must be `file:///path`, and an encrypted dataset needs both `keyformat` and `keylocation`. `keylocation = "prompt"`, or leaving it to default to that, is refused. Put the key file on the host before this step, with a `file` step and a write-only secret, and point `keylocation` at that regular file, not a device, a pipe or a link.

**Removing the step.** By default nothing happens on the host. With `force = true` in the state being removed, the step runs `zfs destroy`, never `-r`, `-R` or `-f`. It refuses a dataset with children, snapshots or bookmarks, which also covers one whose snapshots have clones, and names them in the error; zfs itself refuses one that's mounted and busy. Every plan with `force = true` warns that the step can destroy data.

**Renaming or moving it.** A step is never replaced, since the old half of a replacement would run with the old state's `force` and destroy the dataset as a side effect. A new `name`, a new host address, or a new port that reaches another machine plans an update, and the apply refuses it. Remove the step and apply, with `force = true` first if you want the old dataset destroyed, then add a step for the new one. A replacement OpenTofu decides on its own, as with `-replace` or a tainted step, can't be told apart from a removal, and with `force` it destroys the dataset.

**Quoting.** Names, property names and values are checked before anything runs: a name is `pool/dataset` without `@`, `#`, whitespace or a part starting with `-`, a property name is zfsprops(7)'s, under 256 bytes, and a value is under 8,192 bytes and can't hold a newline or a NUL. Short names zfs also takes, such as `compress`, `recsize` or `volblock`, are refused with the full name to use, since `zfs get` prints the full one and the step would never see its property set. Every value is quoted for the shell. `zfs get`, `zfs create`, `zfs list` and `zfs destroy` get `--` before the name. `zfs set` doesn't: in OpenZFS 2.1 it takes no options, so it refuses a first argument starting with `-` as an invalid option, and reads a later `--` as a dataset name. Nothing the step passes it starts with `-`.

One gap remains. `zfs get` prints a user property's value as it is, so someone allowed to set user properties on the dataset, root or a user given `userprop` with `zfs allow`, could put a newline in one and make a user property the step sets, and the dataset lacks, read as set.
