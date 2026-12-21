// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package system

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

func TestSysctl(t *testing.T) {
	s := Sysctl{Key: "net.ipv4.ip_local_port_range", Value: "1024   65000"}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := s.Path(); got != "/etc/sysctl.d/90-conn3x-net.ipv4.ip_local_port_range.conf" {
		t.Fatalf("path = %s", got)
	}
	if got := s.Content(); got != "# Managed by Conn3x.\nnet.ipv4.ip_local_port_range = 1024 65000\n" {
		t.Fatalf("content = %q", got)
	}
	// sysctl -n separates multi-value settings with tabs.
	if !s.Matches("1024\t65000\n") || s.Matches("32768\t60999\n") {
		t.Fatal("Matches compares the wrong thing")
	}
	if got := (Sysctl{Key: "net.ipv4.conf.eth0/100.rp_filter", Value: "1"}).Path(); strings.Count(got, "/") != 3 {
		t.Fatalf("a / in the key leaked into the file name: %s", got)
	}
	for _, bad := range []Sysctl{
		{Key: "", Value: "1"},
		{Key: "ip_forward", Value: "1"},
		{Key: "net.ipv4.ip_forward; reboot", Value: "1"},
		{Key: "net/../../etc", Value: "1"},
		{Key: "net.ipv4.ip_forward", Value: ""},
		{Key: "net.ipv4.ip_forward", Value: "1\nkernel.panic = 1"},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestValidateHostname(t *testing.T) {
	for _, ok := range []string{"web1", "web-1.example.com", "a", strings.Repeat("a", 63)} {
		if err := ValidateHostname(ok); err != nil {
			t.Errorf("rejected %q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-web", "web-", "web_1", "web 1", "web..example", strings.Repeat("a", 64), strings.Repeat("a.", 33)} {
		if ValidateHostname(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestTimezone(t *testing.T) {
	for _, ok := range []string{"UTC", "Europe/Dublin", "America/Argentina/Buenos_Aires", "Etc/GMT+5"} {
		if err := ValidateTimezone(ok); err != nil {
			t.Errorf("rejected %q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "../etc/passwd", "Europe/../../etc", "/UTC", "Europe/", "Europe Dublin"} {
		if ValidateTimezone(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for link, want := range map[string]string{
		"/usr/share/zoneinfo/Europe/Dublin\n": "Europe/Dublin",
		"../usr/share/zoneinfo/Etc/UTC\n":     "Etc/UTC",
		"":                                    "",
	} {
		if got := zoneFromLink(link); got != want {
			t.Errorf("zoneFromLink(%q) = %q, want %q", link, got, want)
		}
	}
}

func TestSysctlKeyIsNotAFlag(t *testing.T) {
	if (Sysctl{Key: "-p/etc/shadow", Value: "1"}).Validate() == nil {
		t.Fatal("accepted a key that sysctl reads as a flag")
	}
}

// sysctlHost answers sysctl -n with live and every other command with
// success, as Ubuntu 24.04 does when the kernel refuses a key.
type sysctlHost struct {
	live string
	ran  []string
}

func (h *sysctlHost) Run(_ context.Context, cmd string, _ []byte) (ssh.Result, error) {
	h.ran = append(h.ran, cmd)
	if strings.HasPrefix(cmd, "sysctl -n ") {
		return ssh.Result{Stdout: []byte(h.live)}, nil
	}
	return ssh.Result{}, nil
}

func TestApplySysctlChecksTheKernelTookTheValue(t *testing.T) {
	s := Sysctl{Key: "net.ipv4.ip_local_port_range", Value: "20000 60999"}
	h := &sysctlHost{live: "32768\t60999\n"}
	err := ApplySysctl(context.Background(), h, s)
	if err == nil || !strings.Contains(err.Error(), `kept "32768 60999"`) {
		t.Fatalf("apply = %v, want it to fail and name the value the kernel kept", err)
	}

	// sysctl -n separates multi-value settings with tabs.
	h = &sysctlHost{live: "20000\t60999\n"}
	if err := ApplySysctl(context.Background(), h, s); err != nil {
		t.Fatal(err)
	}
	if last := h.ran[len(h.ran)-1]; !strings.HasPrefix(last, "sysctl -n ") || !strings.HasPrefix(h.ran[len(h.ran)-2], "sysctl -p ") {
		t.Fatalf("want sysctl -p, then the read-back, last; ran %q", h.ran)
	}
}

func TestLocale(t *testing.T) {
	for _, ok := range []string{"C", "C.UTF-8", "POSIX", "en_US.UTF-8", "en_GB.utf8", "de_DE", "sr_RS@latin", "ast_ES.UTF-8"} {
		if err := ValidateLocale(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "en US", "en_US.UTF-8;rm -rf /", "../etc", "LANG=en_US"} {
		if ValidateLocale(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// locale -a spells the same locale differently from LANG.
	for a, b := range map[string]string{"en_US.UTF-8": "en_US.utf8", "C.UTF-8": "C.utf8", "de_DE": "de_DE"} {
		if NormalizeLocale(a) != NormalizeLocale(b) {
			t.Errorf("%q and %q should match", a, b)
		}
	}
	if NormalizeLocale("en_US.UTF-8") == NormalizeLocale("en_GB.UTF-8") {
		t.Error("different locales matched")
	}
}

func TestReadLocale(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "locale.conf"), []byte("# set by hand\nLANG=\"en_GB.UTF-8\"\nLC_TIME=C\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := langFrom(readFileString(t, filepath.Join(dir, "locale.conf"))); got != "en_GB.UTF-8" {
		t.Fatalf("langFrom = %q", got)
	}
	if got := langFrom("LC_ALL=C\n"); got != "" {
		t.Fatalf("no LANG gives %q", got)
	}
}

func readFileString(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestApplyLocaleBuildsOnlyThatLocale guards #2272: a bare locale-gen
// deletes every compiled locale /etc/locale.gen doesn't list.
func TestApplyLocaleBuildsOnlyThatLocale(t *testing.T) {
	h := &sysctlHost{}
	if err := ApplyLocale(context.Background(), h, "sr_RS.UTF-8@latin"); err != nil {
		t.Fatal(err)
	}
	script := h.ran[0]
	if !strings.Contains(script, "\nwant='sr_RS.UTF-8@latin'\n") {
		t.Fatalf("locale not quoted into the script:\n%s", script)
	}
	if !strings.Contains(script, `localedef -i "$input" -c -f "$charset" ${alias:+-A "$alias"} "$want"`) {
		t.Fatalf("no localedef for just the one locale:\n%s", script)
	}
	if !strings.Contains(script, `if [ -z "$charset" ]; then`) {
		t.Fatalf("a locale.gen line with no charset must fail, not build as ASCII:\n%s", script)
	}
	if regexp.MustCompile(`(?m)^\s*locale-gen\s*(>|$)`).MatchString(script) {
		t.Fatalf("script still runs a bare locale-gen:\n%s", script)
	}
	if strings.Contains(script, "%!") {
		t.Fatalf("format error in script:\n%s", script)
	}
	if ApplyLocale(context.Background(), h, "de_DE.UTF-8'; rm -rf /'") == nil || len(h.ran) != 1 {
		t.Fatal("an unsafe locale name reached the host")
	}
}
