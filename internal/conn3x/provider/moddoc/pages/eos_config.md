**Experimental.** Network devices are new, and this module may change between releases. It's tested against cEOS-lab 4.37.0F on a local machine, not yet in CI, so try it on a lab switch first.

Use `eos_config` to own a few lines of an Arista EOS switch's configuration: a description on an interface, a neighbor under BGP, a banner. You write each line the way `show running-config` prints it, without the indent, and Conn3x leaves every other line alone.

Every change goes through a named EOS config session. If the switch refuses any line, the session is aborted and nothing changes. If it takes them all, Conn3x commits with a five-minute revert timer, waits, and then confirms the commit over a new SSH login. A change that locks Conn3x out never gets confirmed, so the switch rolls it back by itself. Once confirmed, the running config is saved to startup-config.

### Why it waits before confirming

A change doesn't bite the moment it's committed. On cEOS-lab, turning off SSH took 3 to 6 seconds to stop new logins. Confirm inside that gap and the login still works, so Conn3x would keep a change that's about to lock it out. So it waits `confirm_after` first, 30 seconds unless you say otherwise, and only then tries the new login.

In v0.9.0 that wait is paid once per step, so a switch with ten changed steps takes about five minutes longer to apply. Slower changes, such as ACLs, VRF moves, AAA, or anything on real hardware, may need longer than 30 seconds to take effect; set more in the circuit's `ssh` block:

```
ssh {
  user          = "ops"
  confirm_after = "90s"
}
```

It takes at least `"5s"` and anything under `"4m"`, so the confirm always lands before the five-minute revert.

### One commit per switch

Since v0.10.0, the steps for a switch share one session per apply. Each step adds its lines, nothing goes live until the last one is in, and then one commit, one wait and one confirm make the lot live together. Ten changed steps cost one `confirm_after`, not ten. On cEOS-lab, ten steps with `confirm_after = "10s"` took 13.5 seconds, where one session per step took 97.

The plan shows two more lines per switch. `conn3x_eos_commit.<circuit>__commit` changes only when one of the circuit's `eos_*` steps does. `conn3x_eos_removals.<circuit>__removals` does nothing until you destroy the circuit, and then it commits every removal in one go: seven VLAN steps came off cEOS-lab in 13.2 seconds instead of about 70. A few things follow from sharing:

- If any step fails, the whole session is aborted, the steps before it included, and nothing on that switch changes.
- A switch's session holds one circuit's lines at a time. When two circuits in one configuration have steps on the same switch, the second one's steps wait until the first has committed, so a commit never takes another circuit's lines with it, and a circuit that fails leaves none of its own behind. Before v0.13.0 the circuits shared the session, and the first commit made live what both had added so far.
- A circuit that stops short of its commit, at an error that isn't a step's, keeps its lines waiting until the run ends. Another circuit's steps on that switch wait two minutes for it, then fail and name it. Apply again once the first circuit's error is fixed. The two minutes count from the first circuit's last step, so a circuit whose next step waits that long on something that isn't on the switch, a cloud server being created, say, looks the same. Give the circuit's first `eos_*` step a `depends_on` on what is slow, so the circuit takes its turn only once that is done.
- A step that waits its turn still holds one of the `-parallelism` slots (10 by default). With many circuits on one switch and other work filling the rest, the circuit whose turn it is can't start its next step, and the waiting ones give up after the two minutes. Raise `-parallelism`, or put the switch's steps in fewer circuits.
- If the apply stops before the commit for any other reason, Conn3x aborts the session as it exits.
- A lockout rolls back the whole batch: every step of that apply on the switch, not only the one that cut Conn3x off.
- EOS commits a session by swapping running-config for the session's copy. So if someone edits the switch by hand while the apply is adding lines, Conn3x refuses to commit rather than undo the edit. Nothing changes; apply again.
- `-target` on a single `eos_*` step leaves the commit out, and the staged lines are dropped when the run ends. Target `conn3x_eos_commit.<circuit>__commit` instead: it brings every step with it.
- A step you take out of a circuit that stays still commits its removal on its own, after the circuit's commit.
- Conn3x forgets a removed step as soon as its removal is in the session. So if that session goes nowhere, because a later line was refused or someone changed the switch mid-apply, Conn3x commits the removals again in a session of their own, and the error says it did. Only if that fails too, or another run holds the switch, does the error list lines for you to take off by hand. The same goes for an apply that stops before the commit: the removals are committed as Conn3x exits, and if that fails the run ends with an error that lists them.
- A circuit applied by an older Conn3x has no `__removals` yet. The next apply adds it; until then, destroy pays the wait once per removal.
- Two runs at one switch at once can't both win. The second one aborts the first one's session, and the first run stops with an error saying so, with nothing of it live.

## Example usage

```hcl
step "uplink" {
  eos_config {
    parents = ["interface Ethernet1"]
    lines = [
      "description uplink to core",
      "switchport mode trunk",
    ]
  }
}
```

With `match = "block"`, the block must be exactly these lines, and any other line under it is removed:

```hcl
step "mgmt_acl" {
  eos_config {
    parents = ["ip access-list MGMT"]
    match   = "block"
    lines = [
      "10 permit ip 10.0.0.0/24 any",
      "20 deny ip any any",
    ]
  }
}
```

Lines that hold a secret go in `lines_wo`, which state never keeps:

```hcl
step "aaa" {
  eos_config {
    lines    = ["tacacs-server host 10.0.0.5"]
    lines_wo = ["tacacs-server key use-an-ephemeral-variable-here"]
  }
}
```

<!-- reference -->

## Secrets in lines_wo

`lines_wo` is write-only, so a secret line never lands in state or in the plan. State keeps two things instead: `lines_hmac`, an HMAC of the lines keyed outside state, and `lines_wo_prefixes`, where each line starts up to its secret, such as `tacacs-server key`.

The switch prints most secrets hashed or encrypted, so Conn3x can't compare them with yours. A refresh checks something smaller: that a line starting with each prefix is there. If you change a secret, the HMAC changes and the plan shows an update. The apply then removes the lines each prefix owns and sends yours again. If you remove the line by hand, the step shows as out of sync. But a secret changed by hand on the switch still looks in sync, because the switch can't show which secret it holds.

Rotation hasn't been tried on a real switch yet, only against the test suite's fake one. A change removes the switch's own line as `show running-config` prints it, such as `no tacacs-server key 7 <hash>`, then sends yours. If your switch refuses that, please say so on [#859](https://github.com/conn3xorg/conn3x/issues/859).

A prefix owns every line under the parent that starts with it. A number before an algorithm counts as part of the line's name, so `ntp authentication-key 2 sha1 MyKey` has the prefix `ntp authentication-key 2`, and keys 1 and 2 are separate lines. An encryption type such as the `7` in `tacacs-server key 7 <hash>` doesn't count. Each line in `lines_wo` needs its own prefix, and no line in `lines` can start with one.

`snmp-server community` lines are refused. The community is both its name and its secret, so the switch can't show which community is this step's, and changing or removing it would take out communities other people set. Use an SNMPv3 user instead: `snmp-server user ops monitoring v3 auth sha <secret> priv aes <secret>`.

A line in `lines_wo` must hold a secret Conn3x knows, a key, secret or password; other lines belong in `lines`. Planning `lines_wo` needs the HMAC key, `CONN3X_HMAC_KEY` or `~/.config/conn3x/hmac.key`. Pass the secret through a variable file or `TF_VAR_`, not `-var`, since OpenTofu logs its command line.

## Notes

- The login has to start in privileged mode. Give the user privilege 15 and let EOS honour it at login:

  ```
  username ops privilege 15 role network-admin
  username ops ssh-key ssh-ed25519 AAAA...
  aaa authorization exec default local
  ```

  Without `become`, Conn3x never types `enable`: on a switch with an enable password, `enable` would read the next line of the change as the password. Without the `aaa` line, every step fails and says so.
- EOS has no shell, so `agent` is refused in the circuit's `ssh` block. `become = true` means `enable` (since v0.21.0), with `become_password_file` for an enable password, in a file that is yours alone and not a symlink (`chmod 600`); see [Network devices](/network-devices). Log in with a key, or with a password from `password_file` in the `ssh` block: Conn3x sends it only if the switch still asks after the keys, and until a switch has accepted it, a wrong one goes to one switch at a time and stops at the first that refuses it, so it costs a shared TACACS+ or RADIUS account one failed login, or at most 3 from switches that hang up instead of answering, or that ask for a code after the password, until one switch has accepted it. The file must be yours alone, not a symlink (`chmod 600`).
- A line the switch rewrites, such as `int et1` for `interface Ethernet1`, never matches, and the step shows as changed on every plan. Copy lines from `show running-config`.
- A line can't leave or end the config session, so `end`, `exit`, `configure`, `write`, `copy`, `commit`, `abort`, `reload`, `bash`, `enable`, `disable`, `do`, `run` and `rollback` are refused as a line's first word, and so is any short form of them, such as `conf t` or `wr`. EOS would take the short form for the command, and the lines after it would go live outside the session and its revert timer. Control characters are refused too.
- Don't put secrets in `lines`: state keeps them as written, so a plan warns about a line that looks like one. Use `lines_wo`. In logs and errors Conn3x hides what follows `secret`, `password`, `key`, `key-string`, `community`, `auth` and `priv` on a line.

## From Ansible

`conn3x convert ansible` turns `arista.eos.eos_config` tasks into `eos_config` steps: `lines` (or its alias `commands`) and `parents` carry over. Ansible's defaults, `match: line` and `replace: line`, are what this step does, so they need nothing. `save_when` becomes a note, since Conn3x saves the running configuration after every change; `confirm` becomes one too, since every change goes in under a revert timer; and `backup` becomes a note to set `device_backup_dir` on the circuit. `src`, and any other `match` or `replace`, stay TODOs. `become: true` with `become_method: enable` becomes the `ssh` block's `become`; any other `become_method` stays a TODO, with `become` left off. An enable password in `ansible_become_password` (or `ansible_become_pass`), from the play, `vars_files`, `group_vars` or `host_vars`, is never copied into the output: the `ssh` block gets `become_password_file = var.become_password_file` and a TODO to put the secret on one line in a file only you can read. A play whose tasks are all network modules takes `connection: network_cli` without a TODO.
