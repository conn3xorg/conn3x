// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// TestExecStep converts an exec with each attribute that converts and
// compares the step.
func TestExecStep(t *testing.T) {
	res, err := convertFiles(t, map[string]string{"a/manifests/init.pp": `class a {
  exec { 'migrate':
    command     => 'migrate --to 42',
    path        => ['/opt/app/bin', '/usr/bin'],
    cwd         => '/opt/app',
    environment => ['RAILS_ENV=production', 'PATH=/opt/app/bin:/bin'],
    unless      => ['migrate --check 42', 'test -e /opt/app/.skip'],
    onlyif      => 'test -d /opt/app',
    creates     => '/opt/app/migrated',
    tries       => 3,
    try_sleep   => 5,
    logoutput   => true,
    returns     => [0],
  }
  exec { 'argv':
    command => ['/usr/bin/touch', "it's here", '$HOME'],
    user    => 'app',
    creates => '/tmp/x',
  }
}
`})
	if err != nil {
		t.Fatal(err)
	}
	want := `  step "exec_migrate" {
    retry {
      attempts = 3
      delay    = "5s"
    }
    command {
      command = "cd /opt/app || exit; migrate --to 42"
      unless  = "cd /opt/app || exit; [ -e /opt/app/migrated ] || /bin/sh -c 'migrate --check 42' || /bin/sh -c 'test -e /opt/app/.skip' || ! /bin/sh -c 'test -d /opt/app'"
      environment = {
        PATH      = "/opt/app/bin:/bin"
        RAILS_ENV = "production"
      }
    }
  }
`
	if !strings.Contains(string(res.HCL), want) {
		t.Errorf("got:\n%s", res.HCL)
	}
	want = `      command = "cd / || exit; exec '/usr/bin/touch' 'it'\\''s here' '$HOME'"
      creates = "/tmp/x"
      user    = "app"
`
	if !strings.Contains(string(res.HCL), want) || res.Converted != 2 || len(res.Review) != 0 {
		t.Errorf("got:\n%s", res.HCL)
	}
	for _, n := range []string{timeoutNote, againNote, homeNote, userHomeNote, retryNote, cwdNote, missingNote} {
		if !strings.Contains(string(res.HCL), "TODO(convert): "+n[:40]) {
			t.Errorf("no note %q", n)
		}
	}
}

func TestExecCases(t *testing.T) {
	const at = "review Exec[x] modules/a/manifests/init.pp:2 "
	for _, c := range []struct{ name, body, want string }{
		{"no guard", "exec { 'x': command => '/bin/true' }", at + "has no unless, onlyif, creates or refreshonly; Puppet runs it on every run, a command step only once\n"},
		{"only onlyif", "exec { 'x': command => '/bin/true', onlyif => '/bin/true' }", at + onlyIfOnlyWhy + "\n"},
		{"refreshonly", "exec { 'x': command => '/bin/true', refreshonly => true }", at + "has refreshonly, so Puppet runs it only when something refreshes it, and refresh events don't convert yet\n"},
		{"refreshed", "exec { 'x': command => '/bin/true', creates => '/x', subscribe => Package['p'] }\n  package { 'p': }", "step package_p\n" + at + "is refreshed by a relationship at modules/a/manifests/init.pp line 2, and refresh events don't convert yet\n"},
		{"refresh", "exec { 'x': command => '/bin/true', creates => '/x', refresh => '/bin/false' }", at + "sets refresh, which the converter doesn't convert\n"},
		{"returns", "exec { 'x': command => '/bin/true', creates => '/x', returns => [0, 1] }", at + "sets returns to something other than 0, and a command step fails on any other exit status\n"},
		{"umask", "exec { 'x': command => '/bin/true', creates => '/x', umask => '077' }", at + "sets umask, which the converter doesn't convert\n"},
		{"group", "exec { 'x': command => '/bin/true', creates => '/x', group => 'g' }", at + "sets group, which the converter doesn't convert\n"},
		{"timeout", "exec { 'x': command => '/bin/true', creates => '/x', timeout => 300 }", at + "sets timeout, which the converter doesn't convert\n"},
		{"powershell", "exec { 'x': command => 'Get-Item', creates => '/x', provider => powershell }", at + "has provider => powershell, which the converter doesn't convert\n"},
		{"guard as user", "exec { 'x': command => '/bin/true', unless => '/bin/true', user => 'app' }", at + "runs as app, and Puppet runs its unless and onlyif as that user too, where a command step's unless runs as the login\n"},
		{"bad user", "exec { 'x': command => '/bin/true', creates => '/x', user => 'a b' }", at + "gives user something other than a user's name or uid\n"},
		{"creates list", "exec { 'x': command => '/bin/true', creates => ['/x', '/y'] }", at + "gives creates something other than one path, where the converter takes one\n"},
		{"creates relative", "exec { 'x': command => '/bin/true', creates => 'x' }", at + "has the creates path \"x\", which isn't absolute and clean\n"},
		{"cwd relative", "exec { 'x': command => '/bin/true', creates => '/x', cwd => 'tmp' }", at + "has the cwd \"tmp\", which isn't absolute and clean\n"},
		{"env entry", "exec { 'x': command => '/bin/true', creates => '/x', environment => 'no equals' }", at + "sets environment to something other than NAME=value entries\n"},
		{"env secret name", "exec { 'x': command => '/bin/true', creates => '/x', environment => ['DB_PASSWORD=x'] }", at + "sets environment DB_PASSWORD, a name that looks like a secret's" + execWo + "\n"},
		{"secret command", "exec { 'x': command => '/usr/bin/curl -o /x https://ci:hunter2secret@example.com/x', creates => '/x' }", at + "sets command to a value that holds a secret, which isn't shown\n"},
		{"secret env value", "exec { 'x': command => '/bin/true', creates => '/x', environment => ['URL=https://ci:hunter2secret@example.com/'] }", at + "sets environment to a value that holds a secret, which isn't shown\n"},
		{"secret guard", "exec { 'x': command => '/bin/true', unless => '/usr/bin/curl -fs https://ci:hunter2secret@example.com/' }", at + "sets unless to a value that holds a secret, which isn't shown\n"},
		{"tries", "exec { 'x': command => '/bin/true', creates => '/x', tries => 'many' }", at + "sets tries to something other than a whole number from 0 to 1000\n"},
		{"tries too many", "exec { 'x': command => '/bin/true', creates => '/x', tries => 99999999999 }", at + "sets tries to something other than a whole number from 0 to 1000\n"},
		{"try_sleep too long", "exec { 'x': command => '/bin/true', creates => '/x', tries => 2, try_sleep => '99999999999' }", at + "sets try_sleep to something other than a whole number from 0 to 86400\n"},
		{"tries 0", "exec { 'x': command => '/bin/true', creates => '/x', tries => 0 }", at + "sets tries to 0, which Puppet refuses\n"},
		{"empty guard", "exec { 'x': command => '/bin/true', unless => ' ', path => '/bin' }", at + "has an empty unless\n"},
		{"builtin on path", "exec { 'x': command => 'true', path => '/bin', unless => 'cd /tmp' }", at + `has an unless that starts with "cd", which Puppet looks up on path as a program and fails where there's none, as OpenVox did with export; a command step's sh would run it` + "\n"},
		{"assignment on path", "exec { 'x': command => 'A=1 make', path => '/bin', creates => '/x' }", at + `has a command that starts with a word, which Puppet looks up on path as a program and fails where there's none, as OpenVox did with export; a command step's sh would run it` + "\n"},
		{"inline env secret on path", "exec { 'k': command => 'PGPASSWORD=abc12 psql -c x', path => '/usr/bin', creates => '/x' }", "review Exec[k] modules/a/manifests/init.pp:2 has a command or guard that may pass a secret"},
		{"inline env secret unqualified", "exec { 'k': command => 'PGPASSWORD=abc12 psql -c x', creates => '/x' }", "review Exec[k] modules/a/manifests/init.pp:2 has a command or guard that may pass a secret"},
		{"mysql -p", "exec { 'x': command => '/usr/bin/mysql -uroot -pHunter2Secret9 -e x', creates => '/x' }", at + "has a command or guard that may pass a secret on its command line, such as a password flag or a variable named like one" + execWo + "\n"},
		{"--password value", "exec { 'x': command => '/usr/bin/tool --password Hunter2Secret9', creates => '/x' }", at + "has a command or guard that may pass a secret on its command line"},
		{"curl -u in a guard", "exec { 'x': command => '/bin/true', unless => '/usr/bin/curl -fsu admin:Hunter2Secret9 http://x/' }", at + "has a command or guard that may pass a secret on its command line"},
		{"curl -u in a title", "exec { '/usr/bin/curl -u admin:Hunter2Secret9 http://x/': creates => '/x' }", "review Exec[(a title that holds a secret)] modules/a/manifests/init.pp:2 has a command or guard that may pass a secret"},
		{"sshpass", "exec { 'x': command => '/usr/bin/sshpass -p Hunter2 ssh h', creates => '/x' }", at + "has a command or guard that may pass a secret on its command line"},
		{"password from stdin", "exec { 'x': command => '/usr/bin/podman login --password-stdin r', creates => '/x' }", "step exec_x\n"},
		{"uid:gid", "exec { 'x': command => '/usr/bin/docker run -u 1000:1000 img', creates => '/x' }", at + "has a command or guard that may pass a secret"},
		{"date -u", "exec { 'x': command => '/bin/date -u +%H:%M:%S', creates => '/x' }", "step exec_x\n"},
		{"rsync -au", "exec { 'x': command => '/usr/bin/rsync -au /src/ /dst/', creates => '/x' }", "step exec_x\n"},
		{"password file", "exec { 'x': command => '/usr/bin/tool --password-file /etc/pw', creates => '/x' }", "step exec_x\n"},
		{"ssh -p", "exec { 'x': command => '/usr/bin/ssh -p 2222 h true', creates => '/x' }", "step exec_x\n"},
		{"mkdir -p", "exec { 'x': command => '/bin/mkdir -p /srv/x', creates => '/srv/x' }", "step exec_x\n"},
		{"array with shell", "exec { 'x': command => ['/bin/true'], creates => '/x', provider => shell }", at + "gives command something other than text or a list of words\n"},
		{"unqualified", "exec { 'x': command => 'make', creates => '/x' }", "review Class[a] modules/a/manifests/init.pp:2 Exec[x] has \"make\" to run, which isn't fully qualified, and no path, so Puppet refuses the catalog\n"},
		{"unqualified guard", "exec { 'x': command => '/bin/true', onlyif => 'test -d /x', unless => '/bin/false' }", "review Class[a] modules/a/manifests/init.pp:2 Exec[x] has \"test\" to run, which isn't fully qualified, and no path, so Puppet refuses the catalog\n"},
		{"quoted program", "exec { 'x': command => '\"/opt/my app/run\" --now', creates => '/x' }", "step exec_x\n"},
		{"shell provider", "exec { 'x': command => 'make', creates => '/x', provider => shell }", "step exec_x\n"},
		{"defaults may set path", "Exec { path => '/bin' }\n  exec { 'x': command => 'make', creates => '/x' }", "review Exec[x] modules/a/manifests/init.pp:3 may be changed by"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := summary(t, map[string]string{"a/manifests/init.pp": "class a {\n  " + c.body + "\n}\n"})
			var keep []string
			for _, l := range strings.SplitAfter(got, "\n") {
				if !strings.HasPrefix(l, "note ") {
					keep = append(keep, l)
				}
			}
			if got := strings.Join(keep, ""); !strings.HasPrefix(got, c.want) {
				t.Errorf("got:\n%s", got)
			}
		})
	}
}

// TestExecSecretsNeverShown converts each exec from the scans that found
// a secret in a reason, a converted command or a title, and requires the
// secret nowhere in the circuit, the report, the notes or the error.
func TestExecSecretsNeverShown(t *testing.T) {
	const s = "Zq7wX9"
	for _, body := range []string{
		// The first scan: an inline variable, with path and without, and
		// password flags.
		"exec { 'k': command => 'PGPASSWORD=" + s + " psql -c x', path => '/usr/bin', creates => '/x' }",
		"exec { 'k': command => 'PGPASSWORD=" + s + " psql -c x', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/mysql -uroot -p" + s + " -e x', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/tool --password " + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/curl -u admin:" + s + " http://x/', creates => '/x' }",
		"exec { '/usr/bin/curl -u admin:" + s + " http://x/': creates => '/x' }",
		// The second: quoted values, other flag names, other tools.
		`exec { 'k': command => "/usr/bin/mysql -p'` + s + `' -e x", creates => '/x' }`,
		`exec { 'k': command => '/usr/bin/mysql -p"` + s + `" -e x', creates => '/x' }`,
		`exec { 'k': command => "/usr/bin/curl -u 'admin:` + s + `' http://x/", creates => '/x' }`,
		`exec { 'k': command => '/usr/bin/curl -u "admin:` + s + `" http://x/', creates => '/x' }`,
		`exec { 'k': command => '/usr/bin/tool "--token" ` + s + `', creates => '/x' }`,
		`exec { 'k': command => "/usr/bin/tool \\--token ` + s + `", creates => '/x' }`,
		"exec { 'k': command => '/usr/bin/wget --http-password=" + s + " http://x/', creates => '/x' }",
		"exec { 'k': command => '/opt/app/migrate --db-password " + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/gh auth login --token " + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/tool --auth " + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/tool --api-key=" + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/redis-cli -a " + s + " ping', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/env DB_PASS=" + s + " /opt/app/run', creates => '/x' }",
		"exec { 'k': command => '/bin/true', creates => '/x', environment => ['PGPASSWORD=" + s + "'] }",
		"exec { 'k': command => '/bin/echo root:" + s + " | /usr/sbin/chpasswd', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/mysqladmin -uroot password " + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/sbin/useradd -p " + s + " app', creates => '/x' }",
		"exec { 'k': command => '/bin/true', unless => '/usr/bin/mysql -p" + s + " -e x' }",
		// A title that may hold one, wherever a ref names it: a duplicate,
		// a cycle, a refresh and a relationship with nothing.
		"exec { 'TOKEN=" + s + " /bin/true': creates => '/x' }\n  exec { 'TOKEN=" + s + " /bin/true ': command => '/bin/true', creates => '/x' }",
		"exec { 'X=" + s + " /bin/true': command => '/bin/true', creates => '/x' }\n  exec { 'X=" + s + " /bin/true': command => '/bin/true', creates => '/x' }",
		"exec { 'X=" + s + " /a': command => '/bin/true', creates => '/x', before => Exec['b'] }\n  exec { 'b': command => '/bin/true', creates => '/x', before => Exec['X=" + s + " /a'] }",
		"package { 'p': notify => Exec['X=" + s + " /a'] }\n  exec { 'X=" + s + " /a': command => '/bin/true', creates => '/x' }",
		"exec { 'k': command => '/bin/true', creates => '/x', require => Exec['X=" + s + " /missing'] }",
		"exec { '/usr/bin/mysql -p" + s + "': command => '/bin/true', creates => '/x' }",
	} {
		res, err := convertFiles(t, map[string]string{"a/manifests/init.pp": "class a {\n  " + body + "\n}\n"})
		var out strings.Builder
		if err == nil {
			convert.Report(res, &out, false)
			out.Write(res.HCL)
			for _, is := range append(res.Review, res.Notes...) {
				out.WriteString(is.Task + is.Reason)
			}
		} else {
			out.WriteString(err.Error())
		}
		if strings.Contains(out.String(), s) {
			t.Errorf("%s\nshows the secret:\n%s", body, out.String())
		}
	}
}
