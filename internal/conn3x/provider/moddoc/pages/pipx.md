**Experimental.** Every change tests it on Ubuntu 24.04. See [maturity](/reference/maturity).

Use `pipx` to keep a Python command-line tool, such as `ansible-lint`, `poetry` or `httpie`, installed for one user. On Debian 12, Ubuntu 23.04 and later the system Python is marked externally managed, so `pip install` outside a virtual environment fails, and pipx is the distribution's answer: each tool gets its own venv, and its commands land in `~/.local/bin`. Every plan asks `pipx list` what's there, so a version someone changed by hand shows up in `conn3x drift`.

## Example usage

Install pipx, then a pinned tool for the connecting user:

```hcl
step "pipx_itself" {
  package {
    name = "pipx"
  }
}

step "black" {
  pipx {
    name    = "black"
    version = "24.10.0"
  }
}
```

Give a deploy user the newest release of a tool, in their home:

```hcl
step "deploy_lint" {
  pipx {
    name  = "ansible-lint"
    state = "latest"
    user  = "deploy"
  }
}
```

Take one out:

```hcl
step "no_httpie" {
  pipx {
    name  = "httpie"
    state = "absent"
  }
}
```
<!-- reference -->
## How it works

**pipx.** The host needs the `pipx` command, so put a [`package`](/modules/package) step for `pipx` first. Without it, the step fails and says so.

**Whose tools.** pipx installs per user. Everything runs as the connecting user, or as `user` when you set it, with their permissions and their home, and what's installed belongs to them. Conn3x doesn't set `PIPX_HOME` or `PIPX_BIN_DIR`, so the tool goes where pipx puts it by default: `~/.local/share/pipx` (`~/.local/pipx` with Debian 12's pipx 1.1), with commands in `~/.local/bin`. With `user` set, Conn3x first drops what the connecting session's environment says about where things go: every `PIPX_*` variable, every `PIP_*` variable except the index settings, the `PYTHON*` path variables, `VIRTUAL_ENV` and the `XDG_*` directories. So a `PIPX_HOME` in your environment can't send that user's tools somewhere else. The index settings, `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`, `PIP_TRUSTED_HOST`, `PIP_FIND_LINKS`, `PIP_NO_INDEX`, `PIP_CERT`, `PIP_CLIENT_CERT` and `PIP_PROXY`, are honoured, so a mirror you set there stays the one pip uses. Past those, the run starts from a clean environment, as every run as another user does; [`command`](/modules/command) lists what passes. pipx runs in the C locale, with `LANGUAGE` cleared, so its errors come back in English.

**Reading.** Conn3x reads `pipx list --json` and finds the venv whose main package is `name`, compared the way pip compares names, so `Black` and `black` are the same. A copy installed with `pipx install --suffix` doesn't count. The format is the same in pipx 1.1 (Debian 12), 1.4 (Ubuntu 24.04) and 1.7 (Debian 13).

**Versions.** `version` is one exact version, compared the way pip's `==` does, so `24.10` and `24.10.0` are the same. With it, Conn3x runs `pipx install name==version`, and `pipx install --force name==version` when another version is installed, since pipx otherwise leaves an installed tool alone. Leave `version` out and any installed version is accepted. `state = "latest"` asks the tool's own venv, with `pip install --dry-run --upgrade`, what an upgrade would install, the same way the [`pip`](/modules/pip) step does, with the index options pipx stored when the tool was installed (`--index-url`, `--extra-index-url`, `--trusted-host`, `--find-links`, `--no-index`, `--proxy`, `--cert`, `--client-cert`, `--pre`, `--prefer-binary`, `--no-binary`, `--only-binary`), since `pipx upgrade` uses them too. Output, cache and timeout options (`-q`, `-v`, `--no-cache-dir`, `--timeout`) are left out. Any other stored pip option, such as `--editable`, stops the check with an error naming it. That takes network access at every plan, and it isn't read-only: `pip install --dry-run --report` builds the metadata of a release that ships only as a source archive with the package's own build backend, so the package's code runs as `user` every time you plan. When it's newer than what's installed, the plan shows a change, and apply runs `pipx upgrade`.

**What isn't tracked.** Only the tool you name. Its dependencies, and anything added with `pipx inject`, can change without showing as drift.

**Validation.** `name` must be letters, digits, `.`, `_` and `-`, starting and ending with a letter or digit, so a version, extras, a URL or a path is refused. `version` takes one exact version, so a range or a wildcard is refused too. Both are refused before Conn3x connects.

**Changing a step.** Changing `version` or `state` installs in place, including going down a version. Changing `name` or `user` replaces the step. Leave `state` out and it's `"present"`, even on a step that was `"latest"`: deleting the line plans the switch, and the step stops upgrading.

## Removal

When you delete a `pipx` step, `on_remove` decides what happens on the host. The default, `"forget"`, leaves the tool. `"delete"` runs `pipx uninstall`, which removes its venv and its commands.
