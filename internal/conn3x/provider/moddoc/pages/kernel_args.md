**Tested through a reboot on four VMs.** On DigitalOcean droplets running Rocky Linux 9.8 and 10.2, Ubuntu 24.04 and Debian 13, logged in as a sudo user with `become = true`, the step set its arguments and a second plan showed no changes. After a reboot, `/proc/cmdline` held them, `reboot_required` turned false, and a plan stayed clean. On Rocky, with SELinux enforcing, the files it wrote kept their labels. Removing the step with `on_remove = "delete"` took the arguments out again, and a second reboot confirmed it. On every change, the e2e test checks the same files in Rocky Linux 10, Fedora 45, Debian 13 and Ubuntu 24.04 containers. See [maturity](/reference/maturity).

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

**Arguments.** `args` maps a name to its value. `""` is a bare flag such as `quiet`. A name in `args` appears once, with that value: any other value of it is replaced. A name in `remove` goes, whatever its value. Arguments the step doesn't name stay where they are. The kernel reads `-` and `_` in a name as the same, so the step does too: `remove = ["intel_iommu"]` takes out `intel-iommu=on`. `root` and `BOOT_IMAGE` are the bootloader's and refused.

**Red Hat family.** The apply runs `grubby --update-kernel=ALL --args=... --remove-args=...`. That changes the `options` line of every boot entry, `/etc/kernel/cmdline`, which kernels installed later take their arguments from, and `GRUB_CMDLINE_LINUX` in `/etc/default/grub` when that's set, which `grub2-mkconfig --update-bls-cmdline` uses. This was checked against grubby 8.40 on Rocky Linux 9 and 10 and Fedora 45. `grubby` must be installed; put a `package` step before this one on a minimal image.

grubby matches names literally, so where a line spells a name the other way, such as `intel-iommu` for `intel_iommu`, the step passes that spelling to `--remove-args` as well. grubby also removes names with `sed` over the whole line, where a `.` in a name matches any character, a space or `=` included: removing `a.b` would take `aXb=1`, `a=b`, or `rd rhgb` as one. So before it runs, the step tries grubby's pattern for every name it passes, from the start of each argument on, over each line in its own order and one byte to a `.`, as `sed` reads it in the C locale. If a match is anything but one whole argument the step owns, it refuses and names what grubby would take. grubby's `sed` also leaves a second copy of a name standing right after the first, so the step runs it again, up to eight times, until the copies are gone.

grubby rewrites every argument on a line, not only the step's, through an unquoted `echo` and `sed`, which change a `\` or `&` and expand `*`, `?` and `[`. A line holding any of those, such as `root=LABEL=my\x20disk`, is refused before grubby runs; change that argument by hand. After grubby runs, the step compares every argument it doesn't own with what was there before, and fails if one changed. It also refuses a `/etc/default/grub` that sets `GRUB_CMDLINE_LINUX` with `export`, indented or with `+=`, since grubby only rewrites a line that starts `GRUB_CMDLINE_LINUX=`, and a `GRUB_CMDLINE_LINUX` holding a `$`, backtick or quote, since grubby writes the value back inside double quotes, where `$(...)` would run. Boot entries may hold those, such as `$tuned_params`; grubby leaves them alone there.

Before grubby runs, the step copies the boot entries, `/etc/kernel/cmdline`, `/etc/default/grub` and `/boot/grub2/grubenv` into a new root-only directory under `/var/tmp`. If grubby fails, changes an argument the step doesn't own, or leaves a line without the change, the step copies them back, with their modes and owners, and the error says so. If a copy can't go back, the error says that instead and names the directory, which is left in place. A boot entry, `/etc/kernel/cmdline` or `grubenv` that's a symbolic link is refused before grubby runs, since its `sed -i` would replace the link with a file.

**Debian and Ubuntu.** The apply rewrites the last `GRUB_CMDLINE_LINUX` line in `/etc/default/grub`, keeping the order and the arguments it doesn't own. The kernel gets `GRUB_CMDLINE_LINUX_DEFAULT` on the same line, so a name the step owns is taken out of the last `GRUB_CMDLINE_LINUX_DEFAULT` line too. Then it runs `update-grub`, or `grub-mkconfig -o /boot/grub/grub.cfg` where there's no `update-grub`. If that fails, or the read after it doesn't find the change, `/etc/default/grub` is put back as it was. The write itself checks, just before it replaces the file, that `/etc/default/grub` hasn't become a link. A value written with shell syntax, such as `"$GRUB_CMDLINE_LINUX quiet"`, or with `+=`, isn't rewritten: the step fails and says so.

**Reading.** Every plan reads `/proc/cmdline` and what the next boot, and a later kernel, will use. On the Red Hat family that's each entry from `grubby --info=ALL`, `/etc/kernel/cmdline` and `GRUB_CMDLINE_LINUX` when it's set. On Debian and Ubuntu it's `GRUB_CMDLINE_LINUX` and `GRUB_CMDLINE_LINUX_DEFAULT` as `grub-mkconfig` sees them, after `/etc/default/grub.d/*.cfg`, and each `linux` or `linuxefi` line of `/boot/grub/grub.cfg` that boots one of the host's own kernels. That's an image `update-grub` lists, `/boot/vmlinuz-*`, `/boot/vmlinux-*`, `/vmlinuz-*`, `/vmlinux-*` or `/boot/kernel-*`, that's on this host, matched by file name. memtest86+'s line doesn't count. Neither does an entry os-prober writes for another system, unless its image has the same file name as one here, in which case it counts and has to hold the change too. A recovery entry, the one `update-grub` gives an id ending `-recovery-` and a disk ID, starts with `GRUB_CMDLINE_LINUX_RECOVERY`, which is `single` and, on Ubuntu, `nomodeset`, then `GRUB_CMDLINE_LINUX`: it must hold every argument in `args`, but may keep a name in `remove`, so `remove = ["nomodeset"]` works on Ubuntu. A host with only an unversioned `/boot/vmlinuz` has no line `update-grub` writes for it, and the read says so. `in_sync` is true only when each of them has every argument in `args` with its value and none in `remove`, and `GRUB_CMDLINE_LINUX_DEFAULT` has neither. A missing `/etc/kernel/cmdline` or `grub.cfg`, a `grub.cfg` with no line for one of them, or one `update-grub` didn't write again after `/etc/default/grub` changed, is out of sync. A file in `/etc/default/grub.d` that sets either variable again wins over `/etc/default/grub`; the apply then fails and says so. So does a script in `/etc/grub.d` that writes this host's kernel with other arguments. `/etc/default/grub` and the `/etc/default/grub.d` files are sourced with `sh -e`, as `update-grub` does, so one that fails, at any line, fails the read.

**Rebooting.** The running kernel keeps the arguments it booted with. `reboot_required` is true while `/proc/cmdline` lacks one in `args` or has one in `remove`, and false once the host has booted with them. The step never reboots the host itself.

**What it refuses.** The step needs root, so log in as root or set `become = true` in the `ssh` block. A configured line with a bare `--` isn't in sync and is refused on both families before anything is written: the kernel hands everything after `--` to init, so an argument added there would do nothing. It fails on hosts outside the Red Hat family and Debian and Ubuntu, naming the `ID` it found, and on a Red Hat host with no boot entries. A `/etc/default/grub` that's a symbolic link is refused on both, before anything is written. A name must look like a kernel parameter: letters, digits, `_`, `.` and `-`, not starting with `.` or `-`. A value may hold letters, digits and `_ . , : / = + @ % ~ -`, so no spaces, quotes, `$`, backticks or shell patterns.

## Removal

When you delete a `kernel_args` step, `on_remove` decides what happens. The default, `"forget"`, leaves the arguments as they are. `"delete"` takes the names in `args` out; it doesn't put back what `remove` took.

## From Ansible

There's no conversion. Ansible has no module for the kernel command line, in `ansible.builtin`, `ansible.posix` or `community.general`, so playbooks edit `/etc/default/grub` with `lineinfile` and run `grub2-mkconfig` or `update-grub` from a handler. `conn3x convert ansible` turns that into a `line` step and a handler; replace them with a `kernel_args` step.
