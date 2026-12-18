// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

type kernelArgsVars struct {
	Port, KeyFile, KnownHosts string
	RPM, IOMMU, Strip         bool
}

// A container doesn't boot, so it has no boot entries and update-grub
// can't find its root device: grub-probe fails on overlay. The Red Hat
// images get two fixture entries for the real grubby to edit; Debian and
// Ubuntu get an update-grub stand-in that writes grub.cfg from
// GRUB_CMDLINE_LINUX and _DEFAULT, as grub-mkconfig sources them, so the
// test sees it ran after the edit. Their grub.cfg starts stale.
const (
	kernelArgsEntries = `mkdir -p /boot/loader/entries
for v in 6.1.0 6.2.0; do
  touch /boot/vmlinuz-$v /boot/initramfs-$v.img
  printf 'title Fixture %s\nversion %s\nlinux /vmlinuz-%s\ninitrd /initramfs-%s.img\noptions root=/dev/vda1 ro rhgb console=tty0 quiet\n' $v $v $v $v > /boot/loader/entries/fixture-$v.conf
done
printf 'GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX="rhgb console=tty0 quiet"\nGRUB_ENABLE_BLSCFG=true\n' > /etc/default/grub`
	kernelArgsGrub = `mkdir -p /etc/default /boot/grub
touch /boot/vmlinuz-6.1.0
printf 'GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT="quiet splash"\nGRUB_CMDLINE_LINUX="rhgb console=tty0"  # serial later\n' > /etc/default/grub
echo stale > /boot/grub/grub.cfg
printf '#!/bin/sh\nset -e\n. /etc/default/grub\nfor x in /etc/default/grub.d/*.cfg; do if [ -e "$x" ]; then . "$x"; fi; done\nprintf "menuentry x {\\n\\tlinux\\t/boot/vmlinuz-6.1.0 root=/dev/vda1 ro %%s %%s\\n}\\nmenuentry memtest {\\n\\tlinux\\t/boot/memtest86+x64.efi\\n}\\n" "$GRUB_CMDLINE_LINUX" "$GRUB_CMDLINE_LINUX_DEFAULT" > /boot/grub/grub.cfg\n' > /usr/local/sbin/update-grub
chmod 755 /usr/local/sbin/update-grub`
)

func TestKernelArgs(t *testing.T) {
	const want = "console=ttyS0,115200n8 quiet systemd.unified_cgroup_hierarchy=1"
	for _, image := range linuxImages {
		t.Run(image, func(t *testing.T) {
			h := startHost(t, image)
			rpm := rpmImage(image)
			if rpm {
				h.exec("", "sh", "-c", kernelArgsEntries)
			} else {
				h.exec("", "sh", "-c", kernelArgsGrub)
			}
			w := newWorkdir(t, "kernel_args")
			w.writeAs("main.circuit.hcl", kernelArgsVars{h.port, h.keyFile, h.knownHosts, rpm, false, false})
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")

			if rpm {
				for _, v := range []string{"6.1.0", "6.2.0"} {
					got := h.exec("", "sh", "-c", "grep ^options /boot/loader/entries/fixture-"+v+".conf")
					if strings.TrimSpace(got) != "options root=/dev/vda1 ro "+want {
						t.Errorf("entry %s: %q", v, got)
					}
				}
				if got := strings.TrimSpace(h.exec("", "cat", "/etc/kernel/cmdline")); !strings.HasSuffix(got, " "+want) || strings.Contains(got, "rhgb") {
					t.Errorf("/etc/kernel/cmdline = %q", got)
				}
				if got := h.exec("", "cat", "/etc/default/grub"); !strings.Contains(got, `GRUB_CMDLINE_LINUX="`+want+`"`) {
					t.Errorf("/etc/default/grub:\n%s", got)
				}
			} else {
				if got := h.exec("", "cat", "/etc/default/grub"); !strings.Contains(got, `GRUB_CMDLINE_LINUX="`+want+`"  # serial later`) || !strings.Contains(got, `GRUB_CMDLINE_LINUX_DEFAULT="splash"`) {
					t.Errorf("/etc/default/grub:\n%s", got)
				}
				if got := h.exec("", "cat", "/boot/grub/grub.cfg"); !strings.Contains(got, "\tlinux\t/boot/vmlinuz-6.1.0 root=/dev/vda1 ro "+want+" splash\n") {
					t.Errorf("grub.cfg = %q", got)
				}
			}
			out := w.mustConn3x("plan", "-no-color")
			if !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply:\n%s", out)
			}

			// Taking every argument out of GRUB_CMDLINE_LINUX empties it,
			// and a plan after that is quiet too.
			w.writeAs("main.circuit.hcl", kernelArgsVars{h.port, h.keyFile, h.knownHosts, rpm, false, true})
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := h.exec("", "cat", "/etc/default/grub"); !strings.Contains(got, `GRUB_CMDLINE_LINUX=""`) {
				t.Errorf("/etc/default/grub after taking everything out:\n%s", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after taking everything out:\n%s", out)
			}

			// A link at /etc/default/grub is refused before anything is
			// written: replacing it would leave a 0777 file root sources.
			h.exec("", "sh", "-c", "cp -p /etc/default/grub /etc/grub.real && chmod 600 /etc/grub.real && ln -sf /etc/grub.real /etc/default/grub")
			w.writeAs("main.circuit.hcl", kernelArgsVars{h.port, h.keyFile, h.knownHosts, rpm, true, false})
			if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code == 0 || !strings.Contains(out, "symbolic link") {
				t.Errorf("apply through a link: exit %d\n%s", code, out)
			}
			if got := strings.TrimSpace(h.exec("", "stat", "-c", "%F %a", "/etc/default/grub", "/etc/grub.real")); got != "symbolic link 777\nregular file 600" {
				t.Errorf("after: %q", got)
			}
		})
	}
}

// grubProbeStub answers grub-probe for a container, whose root is on
// overlay, as a real disk would; the rest of update-grub is Debian's or
// Ubuntu's own.
const grubProbeStub = `cat > /usr/sbin/grub-probe <<'P'
#!/bin/sh
case "$*" in
  *--target=fs_uuid*) echo 1111-2222 ;;
  *--target=fs*) echo ext2 ;;
  *--target=partmap*) echo gpt ;;
  *--target=abstraction*) ;;
  *--target=drive*) echo '(hd0,gpt1)' ;;
  *--target=compatibility_hint*) echo hd0,gpt1 ;;
  *) echo /dev/vda1 ;;
esac
P
chmod 755 /usr/sbin/grub-probe
mkdir -p /boot/grub
touch /boot/vmlinuz-6.1.0
printf 'GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT="splash"\nGRUB_CMDLINE_LINUX="console=tty0"\n' > /etc/default/grub`

type kernelArgsGrubVars struct {
	Port, KeyFile, KnownHosts string
	Owned                     bool
}

// With the packaged update-grub, a step that owned nomodeset is removed
// with on_remove = "delete", though Ubuntu's recovery entries keep
// nomodeset from GRUB_CMDLINE_LINUX_RECOVERY.
func TestKernelArgsRealUpdateGrub(t *testing.T) {
	for _, image := range []string{"ubuntu2404", "debian13"} {
		t.Run(image, func(t *testing.T) {
			h := startHost(t, image)
			w := newWorkdir(t, "kernel_args_grub")
			w.writeAs("main.circuit.hcl", kernelArgsGrubVars{h.port, h.keyFile, h.knownHosts, false})
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			h.exec("", "sh", "-c", grubProbeStub)

			w.writeAs("main.circuit.hcl", kernelArgsGrubVars{h.port, h.keyFile, h.knownHosts, true})
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			cfg := h.exec("", "cat", "/boot/grub/grub.cfg")
			if !strings.Contains(cfg, "ro console=tty0 nomodeset quiet splash") || !strings.Contains(cfg, "-recovery-") {
				t.Fatalf("grub.cfg after setting:\n%s", cfg)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after setting:\n%s", out)
			}

			w.writeAs("main.circuit.hcl", kernelArgsGrubVars{h.port, h.keyFile, h.knownHosts, false})
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if got := h.exec("", "cat", "/etc/default/grub"); !strings.Contains(got, `GRUB_CMDLINE_LINUX="console=tty0"`) {
				t.Errorf("/etc/default/grub after removing:\n%s", got)
			}
			cfg = h.exec("", "cat", "/boot/grub/grub.cfg")
			if !strings.Contains(cfg, "ro console=tty0 splash") || (image == "ubuntu2404") != strings.Contains(cfg, "single nomodeset") {
				t.Errorf("grub.cfg after removing:\n%s", cfg)
			}
		})
	}
}
