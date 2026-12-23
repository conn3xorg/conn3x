**Experimental.** Network devices are new, and this module may change between releases. Its end-to-end test passes on IOL-XE 26.02.1 in Cisco Modeling Labs; other IOS XE releases and real hardware haven't been tried, so try it on a lab device first.

Use `ios_user` to keep a local account on a Cisco IOS XE device: its privilege, its password and its SSH keys. Most IOS baselines want two, a break-glass account and an automation account with a key, and this is the step for both. The change goes in like every IOS step does: under a revert timer, then a confirm over a new login and `write memory`, once per device per circuit. See [`ios_config`](/modules/ios_config), including the configuration archive it needs.

The password never reaches the device's CLI, state or logs as text. Conn3x hashes `password_wo` on your machine into the type 9 (scrypt) form IOS stores anyway, sends `username <name> secret 9 <hash>`, and keeps only an HMAC of that hash in state. A refresh can then tell whether the account still holds your password without knowing it, and a password changed on the device by hand shows as drift.

Conn3x guards the account it logs in as, and refuses before anything is typed:

- It won't remove that account, or give it a view.
- It won't lower it below privilege 15, unless the ssh block sets `become` with a `become_password_file`, so `enable` lifts it. With `become` and no password file, Conn3x can't tell whether `enable` will ask for one, so it refuses.
- Its `ssh_keys` must list the key Conn3x logged in with. Conn3x logs in once more to see which key the device took. A password login has no key to keep. If Conn3x can't tell which key it used, as with an SSH certificate or a login that fails, it won't change that account's keys.

The login is the ssh block's `user`, or the `User` its `ssh_config_file` gives. Names compare without case, as IOS's local logins do, and if Conn3x can't tell its login, it changes no account at all. Removing the step deletes the account, as with every step that grants access, unless `on_remove = "forget"`.

## Example usage

An automation account that logs in with a key only:

```hcl
step "automation" {
  ios_user {
    name      = "automation"
    privilege = 15
    ssh_keys  = ["ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQExampleKeyOnlyForDocs0 automation@ci"]
  }
}
```

A break-glass account, with the password from an ephemeral variable so it stays out of state and plan files:

```hcl
step "break_glass" {
  ios_user {
    name        = "breakglass"
    privilege   = 15
    password_wo = "use-an-ephemeral-variable-here"
  }
}
```

Remove every account but these, the login included:

```hcl
step "only_ours" {
  ios_user {
    name       = "automation"
    privilege  = 15
    purge      = true
    keep_users = ["ops", "breakglass"]
  }
}
```
<!-- reference -->
## How it works

**The account line.** A new account's first line carries its secret, so it never exists for a moment without one. Without `password_wo`, that secret is a fixed type 9 hash no password is known to give, which makes the account key-only. Later changes go in as their own lines, `username <name> privilege 15` or `username <name> view <view>`, and IOS merges them into the account, keeping its secret. Settings you leave unset are left alone.

**The secret.** The hash's salt comes from your HMAC key and the account, so the same password gives the same hash for one account, which a refresh can compare, and a different hash on every other device. Conn3x never sends `password` (type 0 or 7), which the device could decrypt.

**An account with a password line.** IOS can't hold a `password` (type 0 or 7) and a `secret` for one account: it answers `ERROR: Can not have both a user password and a user secret`. Taking the password off first doesn't work either, since `no username <name> password` removes the whole account. So Conn3x refuses `password_wo` for such an account, before anything is typed. Remove the password line, or the account, by hand first. Its privilege, view and keys can still be set.

**Names and case.** IOS's local accounts ignore case: `username Admin` goes into the existing `admin` account and replaces its secret. Conn3x reads accounts the same way, and refuses a step whose name differs in case from the account on the device, naming the device's spelling, so you can fix the step. `ip ssh pubkey-chain` keeps names apart by case, and a key login only works when the entry is spelled as the login is, so Conn3x writes the entry in exactly the step's case.

**SSH keys.** IOS keeps a key under `ip ssh pubkey-chain` as a `key-hash` line: its type and a hash of the key. Conn3x works out the SHA-256 hash from each line in `ssh_keys` and sends `key-hash <type> <SHA-256>`, the form IOS prints a `key-string` entry back in, which it takes without the warning it gives for MD5. An entry already there as MD5, as Ansible's `ios_user` writes them, still matches its key and is left as it is; only keys that change are written, in SHA-256. `ssh_keys` is the account's whole set: a key that isn't listed is taken off, before new ones go on. Leave it unset to leave the keys alone. IOS XE keeps at most two keys per account, so `ssh_keys` takes two at most, each once.

**Entries in another case.** IOS can hold pubkey-chain entries for one account under several spellings, such as `alice` and `ALICE`, left by hand or by another tool. Conn3x counts them all as the account's. With `ssh_keys` set, a key under any of them that the list doesn't name comes off, and an entry left with no keys goes; keys go on under the entry spelled as the step. Removing the account removes every spelling's entry. RSA, Ed25519 and ECDSA keys work on IOS XE 26.02.

**Removing an account.** IOS XE 26.02 calls `no username alice secret 9 <hash>` an incomplete command, so Conn3x sends `no username alice`, then removes its pubkey-chain entries, every spelling of the name, the same way. IOS can ask `[confirm]` before it drops an account, and Conn3x answers it.

**state and purge.** `state = "absent"` makes sure the account isn't there. `purge = true` removes every other account `keep_users` doesn't name, with its keys, and every pubkey-chain entry, in any case, that no kept account goes by, such as one left behind without its account. Name every account other steps manage in `keep_users`, or the purge takes them out. A purge that would remove the account Conn3x logs in as is refused.

## Removal

By default, deleting an `ios_user` step deletes the account and its keys. With `on_remove = "forget"`, Conn3x stops tracking it and leaves it on the device. It won't delete the account it logs in as either way; set `on_remove = "forget"` to drop that step.

## From Ansible

`conn3x convert ansible` turns `cisco.ios.ios_user` tasks into `ios_user` steps: `name`, `privilege` and `view` carry over, and `state: absent` becomes `state = "absent"`. `sshkey` converts to `ssh_keys` only with `purge_keys: true`, because without it Ansible adds the keys to the account's, while this step's `ssh_keys` are all of them. `configured_password` becomes a TODO to set `password_wo`, and its value isn't copied. `hashed_password`, `nopassword`, `password_type: password`, `aggregate` and `purge` stay TODOs.
