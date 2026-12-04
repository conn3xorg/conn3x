// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// With -host-modules, a task whose module has no Conn3x step runs that
// module from the Ansible installed on the host: it plans, applies, plans
// clean, and a hand change shows as drift (#1770). It installs ansible-core
// from PyPI and community.general from Galaxy, so it needs the internet.
func TestConvertHostModules(t *testing.T) {
	if os.Getenv("CONN3X_E2E_ANSIBLE") == "" {
		t.Skip("set CONN3X_E2E_ANSIBLE=1 to run: it downloads ansible-core and community.general")
	}
	h := startHost(t, "rocky10")
	h.exec("", "sh", "-c", "dnf -y -q --setopt=best=False install python3-pip attr && python3 -m pip install -q ansible-core && ansible-galaxy collection install community.general >/dev/null && mkdir -p /srv && touch /srv/report.csv")

	// The playbook says xattr, which isn't a builtin: the program follows
	// the installed ansible-core's routing to community.general.xattr.
	route := h.exec("", "python3", "-c", "import ansible, os, yaml; print(yaml.safe_load(open(os.path.join(os.path.dirname(ansible.__file__), 'config', 'ansible_builtin_runtime.yml')))['plugin_routing']['modules']['xattr']['redirect'])")
	if strings.TrimSpace(route) != "community.general.xattr" {
		t.Fatalf("this ansible-core routes xattr to %q; pick another short name that redirects", route)
	}

	w := newWorkdir(t, "convert_host_modules")
	w.writeAs("play.yml", nil)
	if out, code := w.conn3x("convert", "ansible", "-host-modules", "-out", "play.tf", "play.yml"); code != 0 || !strings.Contains(out, "Converted the 1 task.") {
		t.Fatalf("convert exited %d:\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(w.dir, "conn3x_ansible_module.py")); err != nil {
		t.Fatal(err)
	}
	tf, err := os.ReadFile(filepath.Join(w.dir, "play.tf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tf), `module = "xattr"`) {
		t.Fatalf("want the short name kept for the host to route:\n%s", tf)
	}
	patched := strings.Replace(string(tf), "private_key_file = var.ssh_private_key_file",
		fmt.Sprintf("private_key_file = var.ssh_private_key_file\n    port = %s\n    known_hosts_file = %q", h.port, h.knownHosts), 1)
	vars := fmt.Sprintf("box_hosts = { box = \"127.0.0.1\" }\nssh_user = \"root\"\nssh_private_key_file = %q\n", h.keyFile)
	for name, content := range map[string]string{"play.tf": patched, "terraform.tfvars": vars} {
		if err := os.WriteFile(filepath.Join(w.dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	w.mustConn3x("init", "-no-color")
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "1 to add") {
		t.Fatalf("first plan:\n%s", out)
	}
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := h.exec("", "getfattr", "--absolute-names", "--only-values", "-n", "user.owner", "/srv/report.csv"); got != "finance" {
		t.Fatalf("user.owner after apply is %q", got)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}

	h.exec("", "setfattr", "-n", "user.owner", "-v", "marketing", "/srv/report.csv")
	out := w.mustConn3x("plan", "-no-color")
	if !strings.Contains(out, "1 to change") || !strings.Contains(out, "marketing") {
		t.Fatalf("plan after a hand change shows no drift:\n%s", out)
	}
	t.Logf("plan after a hand change:\n%s", out)
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := h.exec("", "getfattr", "--absolute-names", "--only-values", "-n", "user.owner", "/srv/report.csv"); got != "finance" {
		t.Fatalf("user.owner after the second apply is %q", got)
	}
}
