**Tested with a real Red Hat account in a RHEL 9 container, not yet on a RHEL VM or on RHEL 10.** In a UBI 9 container running systemd, reached with `container`, it registered with an activation key and a second plan showed no changes. A `package` step installed tmux from `rhel-9-for-aarch64-baseos-rpms`, and `on_remove = "delete"` unregistered the system. The key never appeared in `ps` while the registration ran. See [maturity](/reference/maturity).

Use `rhel_subscription` to register a Red Hat Enterprise Linux host with Red Hat Subscription Management. A host from a bare ISO or a bring-your-own-subscription cloud image isn't registered, so dnf has no repositories, and your first `package` step fails. Put this step first and the repositories are there by the time it runs.

## Example usage

Register with an activation key, the way most fleets do it. Steps run in the order they're written, so the repositories are there for the package:

```hcl
step "rhsm" {
  rhel_subscription {
    org_id            = "1234567"
    activation_key_wo = "use an ephemeral variable here"
  }
}

step "tools" {
  package {
    name = "tmux"
  }
}
```

Or with a Red Hat login, and unregister the host when the step goes:

```hcl
step "rhsm" {
  rhel_subscription {
    username    = "ops@example.com"
    password_wo = "use an ephemeral variable here"
    on_remove   = "delete"
  }
}
```

In a real configuration, set `activation_key_wo` or `password_wo` from a variable with `ephemeral = true`, as [Secrets in files](/concepts#secrets-in-files) shows.
<!-- reference -->
## How it works

**Reading.** Every plan runs `subscription-manager identity`. If it says the host is registered, the plan is quiet. If it says `This system is not yet registered`, the plan shows a change, and the apply registers it. That's all the step checks: it doesn't compare the organization the host is in with `org_id`.

**Registering.** The apply registers the host, then runs `subscription-manager refresh`, so `/etc/yum.repos.d/redhat.repo` is written before the next step. Registering doesn't attach a subscription. With Simple Content Access a registered host gets its content without one; an account still in the older entitlement mode needs one attached, which this step doesn't do yet.

**Root and RHEL only.** The step needs root, so log in as root or set `become = true` in the `ssh` block. On a host whose `/etc/os-release` `ID` isn't `rhel` it fails, naming the host and the `ID` it found. CentOS Stream, Rocky Linux, AlmaLinux and Fedora don't register with Red Hat; they have repositories of their own.

**Changing a step.** A new `activation_key_wo` or `password_wo` alone doesn't register the host again, since neither is stored anywhere to compare with. Changing `org_id` or `username` replaces the step. With `on_remove = "delete"` that unregisters the host and registers it again with the new details; with the default, the host keeps the registration it has.

## Keeping the key off the command line

`subscription-manager register --activationkey=...` or `--password=...` would put the secret in the process list for as long as the registration runs, where any user on the host can read it with `ps`. `subscription-manager` has no option to read either one from a file or from stdin, on RHEL 9 (1.29) or RHEL 10 (1.30), and `rhc` isn't installed in every image, so the step can't count on it.

So the step doesn't run `subscription-manager register`. It talks to `rhsm-service`, the D-Bus service that `subscription-manager` ships. A short Python script asks the service for a private connection, passes the registration over it, and closes it. Conn3x sends the organization, key, username and password to that script as JSON on stdin. The script itself holds no secret, nothing secret is on any command line, and an error from the service has the secret taken out before you see it.

**With `become` through sudo, check the host's sudoers.** If `log_input` or `log_stdin` is set for the account Conn3x logs in as, by a `Defaults` line or a `LOG_INPUT` tag, sudo records the standard input of every command it runs, so the activation key or password ends up in that I/O log. sudoers can set this per user, per command or per host, so Conn3x can't reliably tell from outside and doesn't check. Turn it off for that account, or log in as root. `doas` has no I/O logging, so it doesn't have this problem.

State keeps `org_id`, `username` and whether the host is registered. It never holds the key or the password, not even a hash.

## Removal

When you delete a `rhel_subscription` step, `on_remove` decides what happens on the host. The default, `"forget"`, leaves it registered, since unregistering takes its repositories away. `"delete"` runs `subscription-manager unregister`.

## From Ansible

`conn3x convert ansible` turns `community.general.redhat_subscription` tasks into `rhel_subscription` steps. `org_id` and `username` carry over. The task's `activationkey` or `password` is never copied: a TODO says to set `activation_key_wo` or `password_wo` from an ephemeral variable. In a role, a task with `no_log` whose `activationkey` or `password` is one role default and nothing else sets the write-only argument from that variable instead.

A task stays a TODO with the reason when:

- it has `state: absent`; set `on_remove = "delete"` and remove the step instead
- it sets both `activationkey` and `password`, `activationkey` without `org_id`, or `password` without `username`
- it sets `pool_ids`, `pool`, `release`, `auto_attach`, `environment`, `consumer_name`, `server_hostname`, `syspurpose`, `force_register` or any other option the step doesn't have
- it's a loop, or `key=value` text
