// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package realm

import (
	"slices"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	good := Join{Domain: "ad.example.com", Username: "joiner"}
	for _, j := range []Join{
		good,
		{Domain: "AD.Example.com", Username: "svc_join.1", OU: "OU=Linux Servers,DC=ad,DC=example,DC=com", ComputerName: "WEB-01"},
		{Domain: "ad.example.com", Username: "joiner@CORP.EXAMPLE.COM", ComputerName: "a"},
	} {
		if attr, err := j.Check(); err != nil {
			t.Errorf("%+v: %s: %v", j, attr, err)
		}
	}
	for want, js := range map[string][]Join{
		"domain": {
			{Domain: "ad", Username: "u"}, {Domain: "-ad.example.com", Username: "u"}, {Domain: "ad.example.com;id", Username: "u"},
			{Domain: "ad.example.com\n", Username: "u"}, {Domain: "ad .example.com", Username: "u"}, {Domain: "ad.example.123", Username: "u"},
			{Domain: "", Username: "u"}, {Domain: "ad.exa$mple.com", Username: "u"},
		},
		"username": {
			{Username: ""}, {Username: "-U"}, {Username: "a b"}, {Username: "a;b"}, {Username: "a\nb"}, {Username: "a\x00b"}, {Username: `LAB\joiner`},
			{Username: "a@"}, {Username: "a@b"}, {Username: "a@b.c@d.e"}, {Username: "$(id)"}, {Username: "a'b"}, {Username: strings.Repeat("a", 65)},
		},
		"ou": {
			{Username: "u", OU: "Servers"}, {Username: "u", OU: "OU=a\n,DC=b"}, {Username: "u", OU: "OU=a;id,DC=b"}, {Username: "u", OU: `OU=a\,b,DC=c`},
			{Username: "u", OU: "OU=a,,DC=b"}, {Username: "u", OU: "OU= a,DC=b"}, {Username: "u", OU: "OU=$(id),DC=b"}, {Username: "u", OU: "OU=a\x00,DC=b"},
			{Username: "u", OU: "OU=" + strings.Repeat("a", 1100)}, {Username: "u", OU: "OU=a'b,DC=c"},
		},
		"computer_name": {
			{Username: "u", ComputerName: "sixteen-chars-xx"}, {Username: "u", ComputerName: "-web"}, {Username: "u", ComputerName: "web-"},
			{Username: "u", ComputerName: "12345"}, {Username: "u", ComputerName: "web.01"}, {Username: "u", ComputerName: "w b"}, {Username: "u", ComputerName: "web\n"},
		},
	} {
		for _, j := range js {
			if j.Domain == "" && want != "domain" {
				j.Domain = good.Domain
			}
			if attr, err := j.Check(); attr != want || err == nil {
				t.Errorf("%+v: got %s, %v; want an error on %s", j, attr, err, want)
			}
		}
	}
	for _, p := range []string{"", "a\nb", "a\rb", "a\x00b", "pw\n"} {
		if CheckPassword(p) == nil {
			t.Errorf("password %q accepted", p)
		}
	}
	if err := CheckPassword(`p@ss w0rd;$(id)'"`); err != nil {
		t.Errorf("a password with shell characters goes on stdin, and is fine: %v", err)
	}
}

const joinedList = `ad.example.com
  type: kerberos
  realm-name: AD.EXAMPLE.COM
  domain-name: ad.example.com
  configured: kerberos-member
  server-software: active-directory
  client-software: sssd
  required-package: oddjob
  required-package: sssd
  login-formats: %U@ad.example.com
  login-policy: allow-realm-logins
`

func TestParseList(t *testing.T) {
	for out, want := range map[string][]string{
		"":         nil,
		"\n":       nil,
		joinedList: {"ad.example.com"},
		"ad.example.com\n  type: kerberos\n  configured: no\n":                                              nil,
		"x.example.com\n  configured: kerberos-member\n":                                                    {"x.example.com"},
		joinedList + "other.example.org\n  domain-name: other.example.org\n  configured: kerberos-member\n": {"ad.example.com", "other.example.org"},
	} {
		got, err := ParseList(out)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: got %q, %v; want %q", out, got, err, want)
		}
	}
	for _, out := range []string{
		"Error: something broke",
		"ad.example.com\n  type kerberos\n  configured: kerberos-member\n",
		"  configured: kerberos-member\n",
		"ad.example.com\n  type: kerberos\n",
		"ad.example.com\n  configured: ipa-member\n",
		"ad.example.com\n  configured: kerberos-member\n\tdomain-name: x\n",
		"ad.example.com\r\n  configured: kerberos-member\n",
		"<html>\n",
		"ad.example.com\n  CONFIGURED: kerberos-member\n",
		"ad.example.com\n  configured: kerberos-member\n  odd key: x\n",
	} {
		if got, err := ParseList(out); err == nil {
			t.Errorf("%q: read as %q", out, got)
		}
	}
}

func TestJoinScriptQuotes(t *testing.T) {
	s := joinScript(Join{Domain: "ad.example.com", Username: "joiner@AD.EXAMPLE.COM", OU: "OU=Linux Servers,DC=ad,DC=example,DC=com", ComputerName: "WEB01"})
	want := `LC_ALL=C realm join --unattended --user='joiner@AD.EXAMPLE.COM' --computer-ou='OU=Linux Servers,DC=ad,DC=example,DC=com' --computer-name='WEB01' 'ad.example.com'`
	if !strings.Contains(s, want+"\n") {
		t.Errorf("join script:\n%s", s)
	}
	if s := joinScript(Join{Domain: "ad.example.com", Username: "u"}); strings.Contains(s, "--computer-") {
		t.Errorf("unset ou and computer_name reached the command:\n%s", s)
	}
}
