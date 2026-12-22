Use `command` to run a shell command for what no module covers yet. A command can't be read back from the host like a file or a package, so give it a guard that says when it has done its job: `creates`, `removes` or `unless`. Conn3x then runs it only while the guard doesn't hold.

## Example usage

Run a command once, until the file it makes exists:

```hcl
step "certs" {
  command {
    command = "openssl req -x509 -newkey rsa:4096 -nodes -days 365 -subj /CN=localhost -keyout /etc/app/tls.key -out /etc/app/tls.crt"
    creates = "/etc/app/tls.crt"
  }
}
```

Run a command unless a check succeeds:

```hcl
step "swap" {
  command {
    command = "fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile"
    unless  = "swapon --show=NAME --noheadings | grep -qx /swapfile"
  }
}
```

Try a download up to six times, ten seconds apart, before the apply fails:

```hcl
step "epel_key" {
  retry {
    attempts = 6
    delay    = "10s"
  }
  command {
    command = "curl -fsSLo /etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-10 https://dl.fedoraproject.org/pub/epel/RPM-GPG-KEY-EPEL-10"
    creates = "/etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-10"
  }
}
```

Run a command again whenever a value changes:

```hcl
step "migrate" {
  command {
    command  = "/opt/app/bin/migrate --to 42"
    triggers = { schema = "42" }
  }
}
```
Give a command a secret on standard input, not on its command line, passed in at run time:

```hcl
step "registry_login" {
  command {
    command  = "podman login --username ci --password-stdin registry.example.com"
    stdin_wo = "use an ephemeral variable here"
    creates  = "/root/.config/containers/auth.json"
  }
}
```
Give the command, and its `unless`, variables of their own:

```hcl
step "install" {
  command {
    command = "make install"
    creates = "/usr/local/bin/app"
    environment = {
      PREFIX = "/usr/local"
    }
  }
}
```

Run a command as another user, such as the one that owns an app's files:

```hcl
step "bundle" {
  command {
    command = "cd /srv/app && bundle install --deployment"
    user    = "app"
    creates = "/srv/app/vendor/bundle"
  }
}
```

Run a command only when an earlier step left the host needing it. The probe reads after `php`, during the apply when `php` has a change pending, so it sees the package that step installed:

```hcl
circuit "web" {
  hosts = { web1 = "203.0.113.10" }
  ssh {
    user = "root"
  }

  step "php" {
    package {
      name = "php-cli"
    }
  }

  probe "has_gmp" {
    command = "php -m | grep -qx gmp"
  }

  step "build_gmp" {
    only_if = data.conn3x_command.web__has_gmp[each.key].exit_code != 0
    command {
      command = "/usr/local/src/php-gmp/build.sh"
      creates = "/usr/local/lib/php/gmp.so"
    }
  }
}
```
Re-export NFS shares once after `/etc/exports` changes, from a handler rather than a step. The handler runs only when a step that notifies it changed something, so it needs no guard:

```hcl
circuit "nfs" {
  hosts = { files1 = "203.0.113.20" }
  ssh {
    user = "root"
  }

  step "exports" {
    file {
      path    = "/etc/exports"
      content = "/srv/share 192.0.2.0/24(rw,sync)\n"
    }
    notify = [handler.reexport]
  }

  handler "reexport" {
    command {
      command = "exportfs -ra"
    }
  }
}
```
Re-export before a later step mounts the share. A `flush` runs the handlers notified above it where it's written, as Ansible's `meta: flush_handlers` does, so the step below finds the new export:

```hcl
circuit "nfs" {
  hosts = { files1 = "203.0.113.20" }
  ssh {
    user = "root"
  }

  step "exports" {
    file {
      path    = "/etc/exports"
      content = "/srv/share 127.0.0.1(rw,sync)\n"
    }
    notify = [handler.reexport]
  }

  flush "exported" {}

  step "mount" {
    command {
      command = "mount -t nfs 127.0.0.1:/srv/share /mnt"
      unless  = "mountpoint -q /mnt"
    }
  }

  handler "reexport" {
    command {
      command = "exportfs -ra"
    }
  }
}
```
<!-- reference -->
## How it works

**Guards.** `creates` holds while its path exists, `removes` while its path is missing, and `unless` while its check command exits with status 0. When you set more than one, all of them have to hold. `creates` and `removes` must be absolute paths.

**Reading.** Every plan checks the guards on the host. If they hold, the step has nothing to do. If they stopped holding, for example because someone deleted the file `creates` names, the plan runs the command again.

**Running.** The command runs with `/bin/sh`. Before running it, Conn3x checks the guards once more and skips the command if they now hold. A non-zero exit status fails the step, with what the command printed in the error. After a successful run, Conn3x checks the guards again and fails the step if they still don't hold, which usually means a guard doesn't match what the command does.

**As another user.** With `user`, the command, its `environment` and its standard input run as that user through `runuser`, or `su` on a host without it, such as Alpine. Either sets `HOME`, `USER` and `LOGNAME` to the user's own, as `sudo -H` does; `runuser` leaves `SHELL` as the login's, and `su` sets it to `sh`. `runuser` needs root, so set `become` in the `ssh` block, unless you log in as that user, when the command just runs. The guards are still checked as the login, so with `become`, as root: a `creates` path only root can see counts as there, where Ansible, which runs the whole task as the other user, wouldn't see it. `user` must be an account name, such as `app` or `www-data`, or a numeric uid. The command starts from a clean environment, whether you log in as root or use `become`. Of the login's, only `HOME`, `USER`, `LOGNAME`, `SHELL`, the locale (`LANG`, `LANGUAGE`, `LC_*`), `TERM`, the proxy variables (`http_proxy`, `https_proxy`, `no_proxy`, `all_proxy`, in either case), the certificate variables (`SSL_CERT_FILE`, `SSL_CERT_DIR`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`) and pip's and npm's index and registry settings pass, and `PATH` is reset to `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin`. So an `LD_PRELOAD`, `OPENSSL_CONF`, `GIT_SSH_COMMAND`, `CC` or `TMPDIR` of yours never reaches the user's command. Set what the command needs in `environment`: that always arrives, `PATH` included. `sh`, `runuser` and `su` themselves are looked for in those directories first, then on the login's `PATH`, so the switch works on a host that keeps them elsewhere, such as NixOS or Guix; there, set `PATH` in `environment` too.

**Without guards.** A command with no guard runs when the step is created, and again only when `command` or `triggers` changes.

**Secrets.** A command line is visible to every user on the host for as long as the command runs, in `ps` and in `/proc`. So a secret doesn't belong in `command`. Put it in `stdin_wo` and have the command read it from standard input, which most tools can do: `--password-stdin`, `--from-file=-`, a trailing `-`, or `read -r token` in a shell script. `stdin_wo` is write-only: state records only `stdin_hmac`, a keyed hash that tells Conn3x when the value changed. If the command prints the value back, Conn3x blanks it from `stdout`, `stderr` and the error. `unless` never gets it, since a plan doesn't have write-only values, and `unless` is itself a command line, so keep secrets out of it too.

**With `become` through sudo, check the host's sudoers.** If `log_input` or `log_stdin` is set for the account Conn3x logs in as, by a `Defaults` line or a `LOG_INPUT` tag, sudo records the standard input of every command it runs, so `stdin_wo` ends up in that I/O log. sudoers can set this per user, per command or per host, so Conn3x can't reliably tell from outside and doesn't check. Turn it off for that account, or log in as root. `doas` has no I/O logging, so it doesn't have this problem.

**With only_if.** A step's [`only_if`](/reference/circuits/steps#only_if) decides at apply whether the command may run. It doesn't make it run: a command that already ran doesn't run again because `only_if` is true again. It runs when a command step always runs, when it's created, when its guards stop holding, or when `command` or `triggers` changes. So if it should run again once what it did is undone, give it a guard that sees that, such as `creates` above. While `only_if` is false it doesn't run at all, guards or not.

**Changes.** Changing `command`, `user`, `stdin_wo`, `creates`, `removes`, `unless` or `triggers` runs the command again, subject to its guards.

**With retry.** Each try runs the command again, as Ansible's `until` does, after checking the guards once more. A command that did part of its work before it failed starts over, so give it a guard or make it safe to repeat.

**Output.** `stdout` and `stderr` keep the output of the last run, up to 4 KiB each. Both are sensitive, so the plan doesn't print them.

Sensitive hides them from the plan, not from state: the state file keeps both in plain text, so anyone who can read your state can read them. When a command fails, the last ten lines it printed are also in the error, which goes to the terminal, to `-json` output and to a `-report` file. Don't print a secret from a command step. If a command has to produce one, such as a join token, have it write the secret to a file on the host with mode `0600`, and read it there.

**From a handler.** A [handler](/concepts#handlers) with a `command` block runs its command where a service handler would restart a unit: once per host, after every step in the circuit, and only when a step that notifies it changed something there. A handler you add to a circuit that's already applied, or a `notify` you add to one, runs nothing until a notifier changes, as in Ansible; the plan shows it created all the same. A notifier that's new in the same apply counts as a change, even where the host already matched it, so a circuit's first apply runs its handlers. If an apply fails before a new handler's turn, it waits for the next change too. It takes `command`, `user` and `environment`, which work as they do on a step, and no guards, `stdin_wo` or `triggers`: its notifiers say when it runs. It follows a service handler's rules, `when`, `retry` and removal included, so an item leaving a looping step's `for_each` runs it only when `on_remove = "delete"` removed something. Editing the command alone runs nothing; the new command runs the next time a notifier changes. A circuit's handlers run in the order they're written, each after the one before it on the same host, so a check such as `nginx -t` written before a reload handler stops the reload when it fails, as in Ansible. A `flush "name" {}` between steps runs, there, each handler a step above it notified since the last flush, in the same order, and the steps below wait for it. A step below that notifies the handler again runs it again, at the next flush or at the end, so a handler can run twice in one apply, as in Ansible. A flush's `when` picks hosts as a step's does; where it's false, the handlers wait for the next flush or the end. A handler's run at a flush is its own resource, `CIRCUIT__NAME__FLUSH`, with the same rules: it's updated in place, keeps what it last ran for until a run succeeds, and a new one runs only if a notifier above the flush changed in the same apply. When it fails, the steps below the flush don't run on that host, as Ansible stops a host whose handler failed. The plan shows the handler as `conn3x_command_action.CIRCUIT__NAME` updated in place whenever what it watches changes, and the apply runs it only if a notifier changed the host or an item's removal deleted something. State keeps what the handler last ran for until a run succeeds. So a failure, which fails the apply with the last lines the command printed, or a failed handler before it that stopped it, leaves it to run on the next apply, even if nothing it watches changed since, as a service handler does. Ansible doesn't: there, a failed handler runs again only if a task notifies it again. To run a handler once by hand, apply with `-replace` on its address.

**Reading the plan.** A command handler's update shows in `runs` whether the apply runs the command, as a [service handler's](/modules/service_action#how-it-works) does: `runs = false -> true` runs it, `runs = false -> (known after apply)` runs it only if the notifier's planned change touches the host, and an update with no `runs` line runs nothing. A new handler shows `runs = (known after apply)`.

## Removal

Deleting a `command` step changes nothing on the host. To undo what a command did, add a step that does that.

## From Ansible

`conn3x convert ansible` turns `command` and `shell` tasks into `command` steps, carrying over `creates` and `removes`. A task's `environment:` mapping becomes the step's `environment`; on another module it stays a TODO. `chdir` becomes `cd <dir> && ` in front of the command. A `shell` task's `executable`, such as `/bin/bash`, runs the command as Ansible's `shell` does, as `'/bin/bash' -c '<command>'`, since a `command` step runs `/bin/sh`, which is dash on Debian and Ubuntu. A `command` task's `executable` is dropped, as Ansible ignores it there. `stdin` becomes `stdin_wo`, with the newline Ansible adds unless `stdin_add_newline` is `false`. It's kept out of state, and `stdin_hmac` plans a change when the text changes. Conn3x tests `creates` and `removes` as plain paths, so one with a glob such as `*` stays a TODO. Written inline, as in `command: make install creates=/usr/local/bin/x chdir=/src`, these options convert as they would under `args:`: like Ansible, the converter takes `creates=`, `removes=`, `chdir=`, `executable=`, `stdin=`, `stdin_add_newline=`, `strip_empty_ends=` and `warn=` out of the line, and every other word stays in the command, `foo=bar` included. A task with neither `creates` nor `removes` stays a TODO, since Ansible runs it on every play: add a guard or `triggers` so Conn3x knows when it's done. A task's `become_user` becomes `user` when `become` is on for it, in the task or its play; in a role, the task's own `become: true` is what switches the user, so it converts too, with a note that switching needs `ssh_become`. Without `become`, `become_user` would switch only if `become` is on somewhere the converter can't see, so it stays a TODO.

A `script` task becomes a `command` step as well. The script goes in `stdin_wo`, read with `file()` from the playbook's `files/` (a role's `files/` is copied into the circuit), and the step saves it with `mktemp`, runs it with its arguments and deletes it. Saving it first means a command in the script that reads standard input gets nothing, rather than the rest of the script. The interpreter is `executable` if the task sets it, and otherwise the script's `#!` line, as the kernel would read it. Only `sh` and `bash` convert, since every host has them; a Python or PowerShell script, a script with no `#!` line and one encrypted with Ansible Vault stay TODOs. `chdir`, `creates` and `removes` carry over as for `command`, and a task with neither guard stays a TODO. A changed script plans the step again, through `stdin_hmac`, but `creates` and `removes` still hold it off, as in Ansible.

In a role, a `stat` task with `path` and `register` becomes `data "conn3x_command"`, run on every host at plan time, when every task before it only reads. Its command is `[ -e 'PATH' ] || [ -L 'PATH' ]`, which matches `stat`'s default `follow: false`: a dangling link still exists. A later `when: X.stat.exists` becomes `data.conn3x_command.X[each.key].exit_code == 0`, and `not X.stat.exists` its negation. The data source reads no file contents, so a probe of a private key doesn't copy the key into state, and it works on directories, big files and files the login user can't read. A `when` on any other field, such as `X.stat.isdir` or `X.stat.checksum`, stays a TODO that names the field, as do `follow: true`, any other argument such as `get_checksum`, and a path starting with `~` or holding a template the converter can't fill in. Since v0.41.0, the path can be, or hold, a role default, such as geerlingguy.jenkins's `{{ jenkins_init_folder }}`. The caller's value is quoted for the shell once the plan has it, with `replace(var.x, "'", "'\\''")` inside the single quotes, so a `'` or `;` in it is still one path. The variable gets validations: it can't hold a `$`, because `stat` would expand it from the host's environment and the quoted path wouldn't, or a NUL, and it must be absolute where it starts the path. The role's own value has to pass them too, and a `$` written in the path stays a TODO for the same reason.

A probe that runs after tasks that change the host, a `stat` or a `command` with `register` and `changed_when: false`, becomes the circuit's `probe` block instead, at the task's place, so it reads after every step above it. The tasks whose `when` reads it get `only_if` on the probe, such as `only_if = data.conn3x_command.php__php_installed[each.key].exit_code != 0`, and keep the rest of the `when`, on role defaults and facts, as their `when`. A probe with a `when` reads every host, since it only reads. A `command` probe without `failed_when: false` or `ignore_errors: true` gets `lifecycle { postcondition { condition = self.exit_code == 0 } }`, as Ansible stops the play when it exits non-zero. The steps after a probe wait for it, so a non-zero exit stops the apply there and the steps below don't run. While a step above it has a change pending the plan doesn't run the probe, so it can't fail on a host those steps haven't changed yet. With a `when`, such a probe stays for review, since it would read, and stop, every host. A gated `command` without `creates` or `removes` converts with a TODO(convert) note, since it won't run again when `only_if` turns true again.

`when: x is changed`, where nothing else reads `x`, becomes `triggers = [<x's step>[each.key].revision]` on a `command` step, when the task that registers `x` became one step on every host. It runs on the first apply too, which the step's TODO(convert) note points out. On any other module it stays a TODO: notify a handler from `x` for a restart or a reload.

A handler that runs `command` or `shell` becomes a handler with a `command` block, read the same way as a task: the same split into words, `exec` and `expand_argument_vars`, `chdir` and `executable`, and a `when` as on a service handler. One with `creates`, `removes` or `stdin` stays a TODO, since a command handler has no guards or standard input, and so does one with its own `notify`, which Ansible fires because the `command` module always reports a change.

`community.general.apache2_module` becomes a `command` step too, as circuit-apache writes it: `a2enmod -q NAME` with `unless = "test -e /etc/apache2/mods-enabled/NAME.load"`, or `a2dismod -q NAME` (with `-f` for `force`) when `state: absent`. Like Ansible's module, it works only on Debian and Ubuntu. A loop, a name that isn't a plain module name, and `ignore_configcheck` stay TODOs.

Ansible's `command` module runs a program with plain arguments, with no shell in between, and a `command` step runs its text through `/bin/sh`. So the converter splits a `command` task's line into words the way Ansible does, with Python's `shlex.split`, and single-quotes every word the shell would otherwise read, so the step's shell hands the program exactly the arguments Ansible would: `echo one ; echo two` becomes `exec echo one ';' echo two`, and prints one line, as in Ansible. The `exec` in front makes the shell run the program from `PATH` rather than its own builtin of the same name, so `echo` and `printf` behave as the binaries Ansible runs. A role default in the line stays a variable, quoted once the plan has its value, with validations that keep Ansible's split of it the same one word. An unclosed quote or a trailing backslash stays a TODO, as Ansible would refuse it. A `shell` task already means the shell, and converts as it is.

Ansible's list form, `argv`, converts as well: `command: {argv: [/usr/bin/touch, /tmp/x]}` becomes `command = "exec '/usr/bin/touch' '/tmp/x'"`, each argument quoted so the step's shell hands the program the words Ansible did, and `exec` in front so the shell runs the program from `PATH` rather than a builtin, as for the line form. A templated argument is filled in the same way `cmd` is. An `argv` that isn't a list of plain values, an empty one, or one beside `cmd`, which Ansible refuses, stays a TODO.

The two modules part company on expansion: `shell` joins a list with `shlex.quote` and expands nothing, which quoting matches exactly, but `command` passes every argument through `expanduser` and `expandvars` first, in both the line and `argv` forms. So an argument starting with `~`, or holding a `$` followed by a letter, digit, `_` or `{`, such as `$HOME`, `${NAME}` or the `$1` in `awk '{print $1}'`, stays a TODO with a reason that names it: Ansible replaces it with the host's value whenever that variable is set, and a quoted word would give the program the text. Add `expand_argument_vars: false` to have `command` mean exactly what quoting does, and the task converts. A `$` followed by anything else is left as it is by Ansible too, so it converts.

A play that sets `become_user`, or `remote_user` without `become`, or that has `ansible.cfg`, `group_vars`, `host_vars` or a `vars_files` file beside it setting who its tasks run as, sends these tasks to review with the reason, because a command does what its user can do. A circuit runs as root under `become` and otherwise as its login user.
