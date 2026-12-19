// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"os/exec"
	"strings"
	"testing"
)

type selinuxPermissiveVars struct{ Port, KeyFile, KnownHosts, Domain string }

// The CI containers have SELinux disabled. As with selinux_port, applying
// the step is a no-op and the next plan should be empty; the enabled-host
// test below covers semanage itself when such a host is available.
func TestSELinuxPermissiveWithoutSELinux(t *testing.T) {
	for _, image := range linuxImages {
		t.Run(image, func(t *testing.T) {
			h := startHost(t, image)
			w := newWorkdir(t, "selinux-permissive")
			w.writeAs("main.circuit.hcl", selinuxPermissiveVars{h.port, h.keyFile, h.knownHosts, "httpd_t"})
			w.mustConn3x("init", "-no-color")
			if out := w.mustConn3x("apply", "-auto-approve", "-no-color"); !strings.Contains(out, "1 added") {
				t.Fatalf("apply:\n%s", out)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply is not empty:\n%s", out)
			}
		})
	}
}

// The images normally have SELinux disabled. When run with an enabled host
// image, exercise the real semanage add, read and delete cycle.
func TestSELinuxPermissive(t *testing.T) {
	for _, image := range linuxImages {
		t.Run(image, func(t *testing.T) {
			h := startHost(t, image)
			if err := exec.Command("podman", "exec", h.container, "sh", "-c", "command -v semanage >/dev/null && selinuxenabled").Run(); err != nil {
				t.Skip("the test host does not have enabled SELinux and semanage")
			}
			w := newWorkdir(t, "selinux-permissive")
			vars := selinuxPermissiveVars{h.port, h.keyFile, h.knownHosts, "httpd_t"}
			w.writeAs("main.circuit.hcl", vars)
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if out := h.exec("", "semanage", "permissive", "-l"); !customPermissiveDomain(out, vars.Domain) {
				t.Fatalf("semanage did not add %s as a customized permissive domain:\n%s", vars.Domain, out)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply is not empty:\n%s", out)
			}

			vars.Domain = ""
			w.writeAs("main.circuit.hcl", vars)
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if out := h.exec("", "semanage", "permissive", "-l"); customPermissiveDomain(out, "httpd_t") {
				t.Fatalf("removing the step left httpd_t permissive:\n%s", out)
			}
		})
	}
}

func customPermissiveDomain(out, domain string) bool {
	customized := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "Customized Permissive Types" {
			customized = true
			continue
		}
		if strings.Contains(line, " Permissive Types") {
			customized = false
		}
		if customized && line == domain {
			return true
		}
	}
	return false
}
