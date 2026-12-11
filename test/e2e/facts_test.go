// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestHostFacts(t *testing.T) {
	families := map[string]string{"rocky10": "redhat rocky", "fedora45": "redhat fedora", "ubuntu2404": "debian ubuntu", "debian13": "debian debian"}
	codenames := map[string]string{"rocky10": "", "fedora45": "", "ubuntu2404": "noble", "debian13": "trixie"}
	for _, image := range linuxImages {
		t.Run(image, func(t *testing.T) {
			h := startHost(t, image)
			w := newWorkdir(t, "facts")
			w.write(circuitVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts})
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")

			want := families[image] + " " + strings.TrimSpace(h.exec("", "uname", "-m")) + " " + strings.TrimSpace(h.exec("", "nproc")) + "\n"
			if got := h.exec("", "cat", "/etc/conn3x-facts"); got != want {
				t.Fatalf("facts file = %q, want %q", got, want)
			}
			if mb, err := strconv.Atoi(strings.TrimSpace(w.mustConn3x("output", "-raw", "memory_mb"))); err != nil || mb < 256 {
				t.Fatalf("memory_mb = %d, %v", mb, err)
			}
			if got := w.mustConn3x("output", "-raw", "os_codename"); got != codenames[image] {
				t.Fatalf("os_codename = %q, want %q", got, codenames[image])
			}
			if got := w.mustConn3x("output", "-raw", "service_manager"); got != "systemd" {
				t.Fatalf("service_manager = %q, want systemd", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply:\n%s", out)
			}
		})
	}
}

// conn3x_host reads the families package manages beyond Red Hat and
// Debian. These images run sshd as PID 1, without systemd, so
// service_manager is sshd, as Ansible's service_mgr reads it.
func TestHostFactsPackageFamilies(t *testing.T) {
	for image, family := range map[string]string{"alpine322": "alpine alpine", "leap156": "suse opensuse-leap", "archlinux": "arch arch"} {
		t.Run(image, func(t *testing.T) {
			if image == "archlinux" && runtime.GOARCH != "amd64" {
				t.Skip("the archlinux image is x86_64 only")
			}
			h := startHost(t, image)
			w := newWorkdir(t, "facts")
			w.write(circuitVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts})
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")

			want := family + " " + strings.TrimSpace(h.exec("", "uname", "-m")) + " " + strings.TrimSpace(h.exec("", "nproc")) + "\n"
			if got := h.exec("", "cat", "/etc/conn3x-facts"); got != want {
				t.Fatalf("facts file = %q, want %q", got, want)
			}
			if mb, err := strconv.Atoi(strings.TrimSpace(w.mustConn3x("output", "-raw", "memory_mb"))); err != nil || mb < 256 {
				t.Fatalf("memory_mb = %d, %v", mb, err)
			}
			if got := w.mustConn3x("output", "-raw", "os_codename"); got != "" {
				t.Fatalf("os_codename = %q, want none", got)
			}
			if got := w.mustConn3x("output", "-raw", "service_manager"); got != "sshd" {
				t.Fatalf("service_manager = %q, want sshd", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply:\n%s", out)
			}
		})
	}
}
