// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package selinux

import (
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// As Rocky Linux 10 prints "semanage permissive -E": the customized list
// only, builtin domains such as dhcpc_hook_t never in it.
const permissiveList = "permissive -a sshd_t\npermissive -a myapp_t\n"

func TestCustomizedPermissive(t *testing.T) {
	if got := customizedPermissive(permissiveList); !slices.Equal(got, []string{"sshd_t", "myapp_t"}) {
		t.Errorf("customized = %q", got)
	}
	if got := customizedPermissive(""); len(got) != 0 {
		t.Errorf("empty: %q", got)
	}
	// The -l listing, translated or not, has bare names: none of them count,
	// builtin ones included.
	if got := customizedPermissive("\nBuiltin Permissive Types \n\nhttpd_t\n\nCustomized Permissive Types\n\nsshd_t\n"); len(got) != 0 {
		t.Errorf("-l output: %q", got)
	}
}

func TestValidateDomain(t *testing.T) {
	for _, ok := range []string{"httpd_t", "container_t", "My_App2_t"} {
		if err := ValidateDomain(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "httpd", "_t", "httpd_t;reboot", "httpd t", "-a_t", "httpd_t\n", "système_t", "my_permissive_t", "permissive_x_t"} {
		if ValidateDomain(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestPermissiveCommands(t *testing.T) {
	h := &host{out: map[string]ssh.Result{"permissive -E": {Stdout: []byte(permissiveList)}}}
	for domain, want := range map[string]bool{"sshd_t": true, "httpd_t": false, "nosuch_t": false} {
		on, got, err := ReadPermissive(ctx, h, domain)
		if err != nil || !on || got != want {
			t.Errorf("%s: on %v, permissive %v, %v", domain, on, got, err)
		}
	}
	if !strings.HasSuffix(h.ran[0], "\nLANGUAGE= semanage permissive -E") {
		t.Errorf("read must list with -E, in English:\n%s", h.ran[0])
	}
	if !strings.Contains(h.ran[0], skipDisabled) || !strings.Contains(h.ran[0], semanage) {
		t.Errorf("read doesn't check SELinux and semanage first:\n%s", h.ran[0])
	}

	h = &host{}
	if err := ApplyPermissive(ctx, h, "httpd_t"); err != nil || !strings.HasSuffix(h.ran[0], "\nLANGUAGE= semanage permissive -a 'httpd_t'") {
		t.Errorf("apply: %v\n%s", err, h.ran)
	}
	h = &host{}
	if err := ApplyPermissive(ctx, h, "httpd_t; reboot"); err == nil || len(h.ran) != 0 {
		t.Errorf("an invalid domain reached the host: %v, %q", err, h.ran)
	}

	// Delete runs -d only for a domain on the customized list.
	h = &host{out: map[string]ssh.Result{"permissive -E": {Stdout: []byte(permissiveList)}}}
	if err := DeletePermissive(ctx, h, "sshd_t"); err != nil || len(h.ran) != 2 || !strings.HasSuffix(h.ran[1], "\nLANGUAGE= semanage permissive -d 'sshd_t'") {
		t.Errorf("delete: %v\n%q", err, h.ran)
	}
	h = &host{out: map[string]ssh.Result{"permissive -E": {Stdout: []byte(permissiveList)}}}
	if err := DeletePermissive(ctx, h, "httpd_t"); err != nil || len(h.ran) != 1 {
		t.Errorf("delete of a domain not customized: %v\n%q", err, h.ran)
	}
	h = &host{out: map[string]ssh.Result{"permissive -E": {Stdout: []byte("disabled\n")}}}
	if on, _, err := ReadPermissive(ctx, h, "httpd_t"); err != nil || on {
		t.Errorf("read without SELinux: on %v, %v", on, err)
	}
	if err := DeletePermissive(ctx, h, "httpd_t"); err != nil || len(h.ran) != 2 {
		t.Errorf("delete without SELinux: %v\n%q", err, h.ran)
	}

	missing := ssh.Result{ExitCode: 1, Stderr: []byte("semanage is not installed; add a package step for policycoreutils-python-utils first\n")}
	h = &host{out: map[string]ssh.Result{"semanage": missing}}
	if _, _, err := ReadPermissive(ctx, h, "httpd_t"); err == nil || !strings.HasPrefix(err.Error(), "semanage is not installed") {
		t.Errorf("read without semanage: %v", err)
	}
}
