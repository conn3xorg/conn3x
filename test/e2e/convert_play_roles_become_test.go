// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A play that becomes with a sudo password, converted with -out, passes
// var.become_password_file to the role circuit it calls, so the role's
// steps get past sudo's prompt as the play's own do (#2430). Only the path
// is in the output, never the password. A role under a when: that reads
// facts gets a root conn3x_host data source, which logs in with the same
// file, so plan gets past sudo too (#2458).
func TestConvertPlayRolesBecomePassword(t *testing.T) {
	for _, tc := range []struct{ name, data, converted string }{
		{"roles list", "convert_play_roles_become", "Converted 2 tasks. 1 thing needs you"},
		{"facts", "convert_play_roles_become_facts", "Converted 3 tasks. 1 thing needs you"},
	} {
		t.Run(tc.name, func(t *testing.T) { playRolesBecomePassword(t, tc.data, tc.converted) })
	}
}

func playRolesBecomePassword(t *testing.T, data, converted string) {
	const pass = "Deploy-Pass-123"
	h := startHost(t, "rocky10")
	addDeploy(h, "", "")
	h.exec("", "sh", "-c", `printf '%s\n' 'Defaults:deploy !pam_acct_mgmt, !pam_session' 'deploy ALL=(ALL) ALL' > /etc/sudoers.d/deploy && visudo -cq`)
	// As in TestFileWithSudoPassword: rootless containers on some CI
	// runners can't run PAM's password helper.
	if err := exec.Command("podman", "exec", h.container, "su", "deploy", "-c",
		"echo "+pass+" | sudo -S -p '' -v").Run(); err != nil {
		t.Skip("this container can't verify sudo passwords (PAM's unix_chkpwd fails in rootless Podman); password sudo is covered on real hosts")
	}
	pw := filepath.Join(t.TempDir(), "sudo-pass")
	if err := os.WriteFile(pw, []byte(pass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	w := newWorkdir(t, data)
	w.writeAs("play.yml", nil)
	role := filepath.Join(w.dir, "roles", "mark", "tasks", "main.yml")
	if err := os.MkdirAll(filepath.Dir(role), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(role, []byte("- name: Role mark\n  lineinfile:\n    line: role\n    path: /etc/role-mark\n    create: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The password TODO is the one thing left for a person.
	if out, _ := w.conn3x("convert", "ansible", "-out", "play.tf", "play.yml"); !strings.Contains(out, converted) {
		t.Fatalf("convert:\n%s", out)
	}
	tf, err := os.ReadFile(filepath.Join(w.dir, "play.tf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(tf), "ssh_become_password_file = var.become_password_file") {
		t.Fatalf("the module doesn't pass the password file:\n%s", tf)
	}
	if strings.Contains(string(tf), "data \"conn3x_host\"") != strings.HasSuffix(data, "_facts") {
		t.Fatalf("facts data source written for %s, or missing:\n%s", data, tf)
	}
	patched := strings.Replace(string(tf), "type        = map(string)", "type        = any", 1)
	// Every ssh block and module gets the host's known_hosts file,
	// however its = is aligned.
	patched = regexp.MustCompile(`(?m)^(\s*)(ssh_)?private_key_file(\s*)= var\.ssh_private_key_file$`).
		ReplaceAllString(patched, fmt.Sprintf("$0\n${1}${2}known_hosts_file = %q", h.knownHosts))
	if strings.Count(patched, "known_hosts_file") < 3 {
		t.Fatalf("not everything to patch is there:\n%s", tf)
	}
	vars := fmt.Sprintf("box_hosts = { box = { address = \"127.0.0.1\", port = %s } }\nssh_user = \"deploy\"\nssh_private_key_file = %q\nbecome_password_file = %q\n", h.port, h.keyFile, pw)
	for name, content := range map[string]string{"play.tf": patched, "terraform.tfvars": vars} {
		if err := os.WriteFile(filepath.Join(w.dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w.mustConn3x("init", "-no-color")
	if out := w.mustConn3x("apply", "-auto-approve", "-no-color"); strings.Contains(out, pass) {
		t.Fatalf("apply printed the password:\n%s", out)
	}
	if got := h.exec("", "sh", "-c", "stat -c '%U %n' /etc/role-mark /etc/play-mark"); got != "root /etc/role-mark\nroot /etc/play-mark\n" {
		t.Fatalf("host has %q, want both files, made by root", got)
	}
	written, _ := filepath.Glob(filepath.Join(w.dir, "circuit-*", "*"))
	for _, p := range append(written, filepath.Join(w.dir, "play.tf"), filepath.Join(w.dir, "terraform.tfstate")) {
		if b, err := os.ReadFile(p); err != nil || strings.Contains(string(b), pass) {
			t.Fatalf("%s holds the password, or can't be read: %v", p, err)
		}
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}
}
