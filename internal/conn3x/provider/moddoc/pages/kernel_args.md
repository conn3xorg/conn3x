**Tested in containers, not yet through a reboot.** The e2e test applies it to Rocky Linux 10, Fedora 45, Debian 13 and Ubuntu 24.04 containers and checks the boot entries, `/etc/kernel/cmdline` and `/etc/default/grub`, and a second plan shows no changes. A container doesn't boot, so its boot entries are a fixture and `update-grub` is a stand-in there. See [maturity](/reference/maturity).

Use `kernel_args` to set the kernel's boot arguments: cgroup v2, an IOMMU, `mitigations=`, a serial console. The step owns only the arguments you name and leaves the rest of the command line alone.

On Debian and Ubuntu a `line` step on `GRUB_CMDLINE_LINUX` and a handler that runs `update-grub` does much the same. On Rocky Linux, RHEL, AlmaLinux and Fedora it doesn't: each boot entry in `/boot/loader/entries` carries its own arguments, and `/etc/default/grub` isn't what the next boot reads. This step edits the entries there with `grubby`, as Red Hat does.

## Example usage

Turn on the unified cgroup hierarchy, keep the boot quiet, and drop the splash screen:

```hcl
step "cgroups" {
  kernel_args {
    args   = { "systemd.unified_cgroup_hierarchy" = "1", "quiet" = "" }
    remove = ["rhgb"]
  }
}
```

New arguments take effect at the next boot. Reboot once they change, with the step's `revision` as the trigger, here in a circuit named `docs`:

```hcl
step "iommu" {
  kernel_args {
    args = { "intel_iommu" = "on", "iommu" = "pt" }
  }
}

step "reboot" {
  reboot {
    triggers = { args = conn3x_kernel_args.docs__iommu[each.key].revision }
  }
}
```

Send the console to the first serial port. An argument named in `args` keeps just the one value, so this also drops any other `console=`:

```hcl
step "serial" {
  kernel_args {
    args = { "console" = "ttyS0,115200n8" }
  }
}
```
<!-- reference -->
## How it works

**Arguments.** `args` maps a name to its value. `""` is a bare flag such as `quiet`. A name in `args` appears once, with that value: any other value of it is replaced, where it stood. A name in `remove` goes, whatever its value. Arguments the step doesn't name stay where they are.

**Red Hat family.** The apply runs `grubby --update-kernel=ALL --args=... --remove-args=...`. That changes the `options` line of every boot entry, `/etc/kernel/cmdline`, which kernels installed later take their arguments from, and `GRUB_CMDLINE_LINUX` in `/etc/default/grub` when that's set, which `grub2-mkconfig --update-bls-cmdline` uses. This was checked against grubby 8.40 on Rocky Linux 9 and 10 and Fedora 45. `grubby` must be installed; put a `package` step before this one on a minimal image.

**Debian and Ubuntu.** The apply rewrites the `GRUB_CMDLINE_LINUX` line in `/etc/default/grub`, not `GRUB_CMDLINE_LINUX_DEFAULT`, and runs `update-grub`, or `grub-mkconfig -o /boot/grub/grub.cfg` where there's no `update-grub`. If that fails, `/etc/default/grub` is put back as it was. A value written with shell syntax, such as `"$GRUB_CMDLINE_LINUX quiet"`, isn't rewritten: the step fails and says so.

**Reading.** Every plan reads `/proc/cmdline` and what the next boot will use: on the Red Hat family each entry from `grubby --info=ALL`, `/etc/kernel/cmdline` and a set `GRUB_CMDLINE_LINUX`; on Debian and Ubuntu `GRUB_CMDLINE_LINUX` as `grub-mkconfig` sees it, after `/etc/default/grub.d/*.cfg`. `in_sync` is true only when every one of them has each argument in `args` with its value and none in `remove`. A file in `/etc/default/grub.d` that sets `GRUB_CMDLINE_LINUX` again wins over `/etc/default/grub`, so the apply fails if one undoes the change.

**Rebooting.** The running kernel keeps the arguments it booted with. `reboot_required` is true while `/proc/cmdline` lacks one in `args` or has one in `remove`, and false once the host has booted with them. The step never reboots the host itself.

**What it refuses.** The step needs root, so log in as root or set `become = true` in the `ssh` block. It fails on hosts outside the Red Hat family and Debian and Ubuntu, naming the `ID` it found, and on a Red Hat host with no boot entries. A name must look like a kernel parameter: letters, digits, `_`, `.` and `-`, not starting with `.` or `-`. A value may hold letters, digits and `_ . , : / = + @ % ~ -`, so no spaces, quotes, `$`, backticks or shell patterns. `grubby` passes arguments through `sed` and unquoted `echo`, so those would be changed or run.

## Removal

When you delete a `kernel_args` step, `on_remove` decides what happens. The default, `"forget"`, leaves the arguments as they are. `"delete"` takes the names in `args` out; it doesn't put back what `remove` took.

## From Ansible

There's no conversion. Ansible has no module for the kernel command line, in `ansible.builtin`, `ansible.posix` or `community.general`, so playbooks edit `/etc/default/grub` with `lineinfile` and run `grub2-mkconfig` or `update-grub` from a handler. `conn3x convert ansible` turns that into a `line` step and a handler; replace them with a `kernel_args` step.
