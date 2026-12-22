Use `gem` to keep a Ruby gem installed with the host's own `gem` command: a CLI such as `bundler` for everyone, or a gem one user's tools need, in their home. Every plan asks `gem list` what's there, so a version someone installed or removed by hand shows up in `conn3x drift`.

## Example usage

Pin a gem system-wide:

```hcl
step "bundler" {
  gem {
    name    = "bundler"
    version = "2.6.9"
  }
}
```

Put one in a user's home, where only they use it:

```hcl
step "deploy_tools" {
  gem {
    name         = "rake"
    user_install = true
    user         = "deploy"
  }
}
```

Keep a gem at the newest version, and take an old one out:

```hcl
step "rubocop" {
  gem {
    name  = "rubocop"
    state = "latest"
  }
}
```

```hcl
step "old_bundler" {
  gem {
    name    = "bundler"
    version = "1.17.3"
    state   = "absent"
  }
}
```
<!-- reference -->
## How it works

**Ruby.** The host needs the `gem` command, so put a [`package`](/modules/package) step first: `ruby` on Debian and Ubuntu, `rubygems` on Rocky Linux and Fedora. A gem with a native extension builds on the host as it installs, so it needs a compiler and Ruby's headers too (`ruby-dev` or `ruby-devel`).

**Where it goes.** Without `user_install`, the gem goes in the system's gem directory, which takes root. With `user_install = true` it goes in the running user's home, as `gem install --user-install` puts it. That's the connecting user, or `user` when you set it: then everything runs as that user, with their permissions, and what's installed belongs to them. Conn3x first drops what the connecting session's environment would tell gem or Ruby: every `GEM_*` and `BUNDLE_*` variable, `GEMRC`, the `RUBY*` variables and the `XDG_*` directories. So a `GEM_HOME` in your environment doesn't send that user's gems somewhere else, and a `RUBYOPT` or `RUBYLIB` of yours isn't passed to their Ruby. Past those, the run starts from a clean environment, as every run as another user does: the proxy and certificate variables, such as `https_proxy` and `SSL_CERT_FILE`, pass, and so does the locale, while an `LD_PRELOAD`, `CC` or `MAKEFLAGS` of yours doesn't reach a native extension's build. [`command`](/modules/command) lists what passes. A step never reads a `.gemrc`, so the result doesn't hang on anyone's settings.

**Versions.** gem keeps versions side by side. `version` is one exact version, compared the way gem does, so `1.0` and `1.0.0` are the same. With `state = "present"` the step installs that version if it's missing and leaves any others. With `state = "absent"` it removes only that version, and without `version` it removes them all. Leave `version` out of a present step and any installed version is accepted, so the plan stays quiet whatever's there. `state = "latest"` asks the gem source at every plan for the newest version, which takes network access, and installs it beside the older ones. It settles until a new release comes out, then the plan shows the change.

**What counts as installed.** What `gem list` sees: the system's gem directories, the running user's own, and the default gems that ship with Ruby. So a gem in either place satisfies a present step. Removing works only on the directory `user_install` names, and a default gem can't be removed at all. Either way the step fails and says so, rather than reporting a change that didn't happen.

**What isn't tracked.** Only the gem you name. gem installs its dependencies at whatever versions fit, and a change to one isn't drift. If those versions matter, give each one a step.

**Changing a step.** Changing `version` or `state` installs in place, including going down a version. Changing `name`, `user_install` or `user` replaces the step.

## Removal

When you delete a `gem` step, `on_remove` decides what happens on the host. The default, `"forget"`, leaves the gem. `"delete"` uninstalls every version of it, and the commands it installed.

## From Ansible

`conn3x convert ansible` turns `community.general.gem` tasks into `gem` steps. `name`, `version`, `state` and `user_install` carry over. Ansible's `user_install` defaults to true, so a task without it becomes a step with `user_install = true`, installing into the home of whoever the play runs as.

A task stays a TODO with the reason when:

- `version` is a requirement such as `~> 1.0`, or it's set with `state: latest`
- it sets `include_doc`, `pre_release`, `env_shebang` or `force` to true, or `include_dependencies` or `norc` to false
- it sets `repository`, `gem_source`, `executable`, `install_dir`, `bindir`, `build_flags` or `override_platform_install_dir`
- it's a loop, or `key=value` text

One thing differs. Ansible compares a pinned version as text, so a pin of `1.0` on a gem that calls itself `1.0.0` installs again on every run, where a step settles.
