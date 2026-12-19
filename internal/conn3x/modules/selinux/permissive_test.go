// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package selinux

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

func TestParsePermissive(t *testing.T) {
	builtin, customized := parsePermissive(`Builtin Permissive Types
unconfined_t

Customized Permissive Types
httpd_t
my_app_t
`)
	if !builtin["unconfined_t"] || builtin["httpd_t"] || !customized["httpd_t"] || customized["unconfined_t"] || !customized["my_app_t"] {
		t.Fatalf("builtin = %v, customized = %v", builtin, customized)
	}
	builtin, customized = parsePermissive("Builtin Permissive Types\n\nCustomized Permissive Types\n")
	if len(builtin) != 0 || len(customized) != 0 {
		t.Fatalf("empty sections = %v, %v", builtin, customized)
	}
}

func TestPermissiveValidate(t *testing.T) {
	for _, domain := range []string{"httpd_t", "a1__t", "A_t"} {
		if err := (Permissive{Domain: domain}).Validate(); err != nil {
			t.Errorf("Validate(%q): %v", domain, err)
		}
	}
	for _, domain := range []string{"", "httpd", "bad-name_t", "_t", "httpd_t; id", "../httpd_t"} {
		if err := (Permissive{Domain: domain}).Validate(); err == nil {
			t.Errorf("Validate(%q) succeeded", domain)
		}
	}
}

type permissiveRunner struct {
	out        string
	disabled   bool
	commands   []string
	failAt     string
	customized map[string]bool
}

func (r *permissiveRunner) Run(_ context.Context, cmd string, _ []byte) (ssh.Result, error) {
	r.commands = append(r.commands, cmd)
	if r.failAt != "" && strings.Contains(cmd, r.failAt) {
		return ssh.Result{ExitCode: 1, Stderr: []byte("semanage failed")}, nil
	}
	if strings.Contains(cmd, "semanage permissive -l") {
		if r.disabled {
			return ssh.Result{Stdout: []byte("disabled\n")}, nil
		}
		return ssh.Result{Stdout: []byte(r.out)}, nil
	}
	if strings.Contains(cmd, "semanage permissive -a ") {
		if r.customized == nil {
			r.customized = make(map[string]bool)
		}
		r.customized["httpd_t"] = true
	}
	if strings.Contains(cmd, "semanage permissive -d ") {
		delete(r.customized, "httpd_t")
	}
	return ssh.Result{}, nil
}

func TestReadPermissive(t *testing.T) {
	for _, tc := range []struct {
		name     string
		out      string
		disabled bool
		wantOn   bool
		wantEnab bool
	}{
		{"customized", "Builtin Permissive Types\nunconfined_t\nCustomized Permissive Types\nhttpd_t\n", false, true, true},
		{"builtin", "Builtin Permissive Types\nhttpd_t\nCustomized Permissive Types\n", false, true, true},
		{"not permissive", "Builtin Permissive Types\nunconfined_t\nCustomized Permissive Types\n", false, false, true},
		{"disabled", "", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &permissiveRunner{out: tc.out, disabled: tc.disabled}
			enabled, got, err := ReadPermissive(context.Background(), r, Permissive{Domain: "httpd_t"})
			if err != nil || enabled != tc.wantEnab || got != tc.wantOn {
				t.Fatalf("ReadPermissive = %v, %v, %v", enabled, got, err)
			}
		})
	}
	if _, _, err := ReadPermissive(context.Background(), &permissiveRunner{}, Permissive{Domain: "bad;name_t"}); err == nil {
		t.Fatal("invalid domain was read")
	}
	r := &permissiveRunner{failAt: "semanage permissive -l"}
	if _, _, err := ReadPermissive(context.Background(), r, Permissive{Domain: "httpd_t"}); err == nil || !strings.Contains(err.Error(), "semanage failed") {
		t.Fatalf("listing failure = %v", err)
	}
}

func TestApplyPermissive(t *testing.T) {
	for _, tc := range []struct {
		name     string
		out      string
		disabled bool
		desired  bool
		wantCmd  string
	}{
		{"add", "Builtin Permissive Types\nCustomized Permissive Types\n", false, true, "semanage permissive -a 'httpd_t'"},
		{"already customized", "Builtin Permissive Types\nCustomized Permissive Types\nhttpd_t\n", false, true, ""},
		{"already builtin", "Builtin Permissive Types\nhttpd_t\nCustomized Permissive Types\n", false, true, ""},
		{"remove", "Builtin Permissive Types\nCustomized Permissive Types\nhttpd_t\n", false, false, "semanage permissive -d 'httpd_t'"},
		{"disabled add", "", true, true, ""},
		{"disabled remove", "", true, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &permissiveRunner{out: tc.out, disabled: tc.disabled, customized: map[string]bool{"httpd_t": strings.Contains(tc.out, "Customized Permissive Types\nhttpd_t")}}
			if err := ApplyPermissive(context.Background(), r, Permissive{Domain: "httpd_t"}, tc.desired); err != nil {
				t.Fatal(err)
			}
			got := strings.Join(r.commands, "\n")
			if tc.wantCmd != "" && !strings.Contains(got, tc.wantCmd) {
				t.Errorf("commands do not contain %q:\n%s", tc.wantCmd, got)
			}
			if tc.wantCmd == "" && (strings.Contains(got, "semanage permissive -a ") || strings.Contains(got, "semanage permissive -d ")) {
				t.Errorf("unexpected change command:\n%s", got)
			}
			if strings.Contains(tc.wantCmd, "permissive -a ") && !r.customized["httpd_t"] {
				t.Error("permissive domain was not recorded as customized")
			}
			if strings.Contains(tc.wantCmd, "permissive -d ") && r.customized["httpd_t"] {
				t.Error("removed domain remains customized")
			}
		})
	}
	if err := ApplyPermissive(context.Background(), &permissiveRunner{
		out: "Builtin Permissive Types\nhttpd_t\nCustomized Permissive Types\n",
	}, Permissive{Domain: "httpd_t"}, false); err == nil || !strings.Contains(err.Error(), "permissive by policy") {
		t.Fatalf("making a policy-permissive domain enforcing = %v", err)
	}
	if err := ApplyPermissive(context.Background(), &permissiveRunner{}, Permissive{Domain: "httpd_t"}, true); err != nil {
		t.Fatal(err)
	}
	r := &permissiveRunner{failAt: "semanage permissive -a"}
	if err := ApplyPermissive(context.Background(), r, Permissive{Domain: "httpd_t"}, true); err == nil || !strings.Contains(err.Error(), "semanage failed") {
		t.Fatalf("apply failure = %v", err)
	}
	r = &permissiveRunner{out: "Builtin Permissive Types\nCustomized Permissive Types\n", failAt: "semanage permissive -a"}
	if err := ApplyPermissive(context.Background(), r, Permissive{Domain: "httpd_t"}, true); err == nil {
		t.Fatal("command failure was ignored")
	}
}

func TestDeletePermissive(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  string
		want bool
	}{
		{"customized", "Builtin Permissive Types\nCustomized Permissive Types\nhttpd_t\n", true},
		{"builtin", "Builtin Permissive Types\nhttpd_t\nCustomized Permissive Types\n", false},
		{"missing", "Builtin Permissive Types\nCustomized Permissive Types\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &permissiveRunner{out: tc.out, customized: map[string]bool{"httpd_t": true}}
			if err := DeletePermissive(context.Background(), r, Permissive{Domain: "httpd_t"}); err != nil {
				t.Fatal(err)
			}
			deleted := strings.Contains(strings.Join(r.commands, "\n"), "semanage permissive -d ")
			if deleted != tc.want {
				t.Errorf("deleted = %t, want %t; commands: %v", deleted, tc.want, r.commands)
			}
		})
	}
	r := &permissiveRunner{out: "Customized Permissive Types\nhttpd_t\n", failAt: "semanage permissive -d"}
	if err := DeletePermissive(context.Background(), r, Permissive{Domain: "httpd_t"}); err == nil {
		t.Fatal("delete failure was ignored")
	}
	if err := DeletePermissive(context.Background(), &permissiveRunner{disabled: true}, Permissive{Domain: "httpd_t"}); err != nil {
		t.Fatal(err)
	}
}

func TestPermissiveCommandRunnerError(t *testing.T) {
	runnerErr := errors.New("connection lost")
	// A separate runner ensures transport errors are returned without being
	// mistaken for an empty permissive list.
	errRunner := runnerFunc(func(context.Context, string, []byte) (ssh.Result, error) {
		return ssh.Result{}, runnerErr
	})
	if _, _, err := ReadPermissive(context.Background(), errRunner, Permissive{Domain: "httpd_t"}); !errors.Is(err, runnerErr) {
		t.Fatalf("ReadPermissive error = %v", err)
	}
}

type runnerFunc func(context.Context, string, []byte) (ssh.Result, error)

func (f runnerFunc) Run(ctx context.Context, cmd string, stdin []byte) (ssh.Result, error) {
	return f(ctx, cmd, stdin)
}

var _ modules.Runner = runnerFunc(nil)
