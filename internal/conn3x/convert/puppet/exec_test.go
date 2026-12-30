// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"strings"
	"testing"
	"time"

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
	for _, n := range []string{plainNote, timeoutNote, againNote, homeNote, userHomeNote, retryNote, cwdNote, missingNote} {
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
		{"powershell", "exec { 'x': command => 'Get-Item', creates => '/x', provider => powershell }", at + "has a provider other than posix or shell, which the converter doesn't convert\n"},
		{"guard as user", "exec { 'x': command => '/bin/true', unless => '/bin/true', user => 'app' }", at + "runs as app, and Puppet runs its unless and onlyif as that user too, where a command step's unless runs as the login\n"},
		{"bad user", "exec { 'x': command => '/bin/true', creates => '/x', user => 'a b' }", at + "gives user something other than a user's name or uid\n"},
		{"creates list", "exec { 'x': command => '/bin/true', creates => ['/x', '/y'] }", at + "gives creates something other than one path, where the converter takes one\n"},
		{"creates relative", "exec { 'x': command => '/bin/true', creates => 'x' }", at + "has the creates path \"x\", which isn't absolute and clean\n"},
		{"cwd relative", "exec { 'x': command => '/bin/true', creates => '/x', cwd => 'tmp' }", at + "has the cwd \"tmp\", which isn't absolute and clean\n"},
		{"env entry", "exec { 'x': command => '/bin/true', creates => '/x', environment => 'no equals' }", at + "sets environment to something other than NAME=value entries\n"},
		{"env secret name", "exec { 'x': command => '/bin/true', creates => '/x', environment => ['DB_PASSWORD=x'] }", at + "has a command or guard that may pass a secret"},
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
		// The third: wrappers and logins, newlines, environment values,
		// other forms and positional secrets.
		"exec { 'k': command => '/usr/bin/docker login -u bot -p " + s + " r', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/podman login -u bot -p " + s + " r', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/docker login -p " + s + " r', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/docker exec db mysql -uroot -p" + s + " -e x', creates => '/x' }",
		"exec { 'k': command => \"/usr/bin/ssh db 'mysql -uroot -p" + s + " -e x'\", creates => '/x' }",
		"exec { 'k': command => '/usr/bin/ssh -p 22 h mysql -p" + s + "', creates => '/x' }",
		"exec { 'k': command => \"/bin/mkdir -p /a\n/usr/bin/mysql -uroot -p" + s + "\", creates => '/x' }",
		"exec { '/usr/bin/docker exec db mysql -p" + s + "': creates => '/x' }\n  exec { '/usr/bin/docker exec db mysql -p" + s + "': creates => '/y' }",
		"exec { '/usr/bin/htpasswd -b /etc/ht admin " + s + "': creates => '/x', before => Exec['b'] }\n  exec { 'b': command => '/bin/true', creates => '/x', before => Exec['/usr/bin/htpasswd -b /etc/ht admin " + s + "'] }",
		"exec { 'k': command => '/bin/true', creates => '/x', environment => ['OPTS=--password " + s + "'] }",
		"exec { 'k': command => '/bin/true', creates => '/x', environment => ['MYSQL_OPTS=-p" + s + "'] }",
		"exec { 'k': command => '/usr/bin/curl --proxy-user a:" + s + " http://x/', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/curl -U a:" + s + " http://x/', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/docker run --env=DB_PASSWORD=" + s + " img', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/helm install x --set=adminPassword=" + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/helm install x --set adminPassword=" + s + "', creates => '/x' }",
		"exec { 'k': command => '/bin/mount -t cifs -o username=a,password=" + s + " //h/s /mnt', creates => '/x' }",
		"exec { 'k': command => \"/usr/bin/mysql \\$'-p" + s + "'\", creates => '/x' }",
		"exec { 'k': command => \"/usr/bin/mysql \\$'-p\\x" + "5a" + "q7wX9'\", creates => '/x' }",
		"exec { 'k': command => '/usr/bin/htpasswd -b /etc/ht admin " + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/sbin/rabbitmqctl add_user app " + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/sbin/rabbitmqctl change_password app " + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/ldapadd -x -D cn=admin -w " + s + " -f /x.ldif', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/smbclient -U a%" + s + " //h/s', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/curl -H \"Authorization: Bearer " + s + "\" http://x/', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/curl --header \"X-Api-Key: " + s + "\" http://x/', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/curl -H \"Cookie: s=" + s + "\" http://x/', creates => '/x' }",
		"exec { 'k': command => \"/usr/bin/mysql -e \\\"CREATE USER a IDENTIFIED BY '" + s + "'\\\"\", creates => '/x' }",
		"exec { 'k': command => \"/usr/bin/psql -c \\\"ALTER USER a WITH password '" + s + "'\\\"\", creates => '/x' }",
		"exec { 'k': command => '/usr/bin/kubectl create secret generic s --from-literal=pw=" + s + "', creates => '/x' }",
		"exec { 'k': command => '/bin/echo " + s + " | /usr/bin/passwd --stdin app', creates => '/x' }",
		// The fourth: a -p's owner is a program in program position, never
		// another flag's value; values that look like ports or paths; and
		// more tools and flag names.
		"exec { 'k': command => '/usr/bin/mysql -u git -p" + s + " gitlab', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/mysql -h mysql.ss -u install -p" + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/psql -U git -p" + s + "', creates => '/x' }",
		"exec { 'k': command => \"/usr/bin/mysql -uroot -e 'select 1 from ps' -p" + s + "\", creates => '/x' }",
		"exec { 'k': command => ['/usr/bin/mysql', '-u', 'git', '-p" + s + "'], creates => '/x' }",
		"exec { 'k': command => '/bin/true', creates => '/x', environment => ['OPTS=-u git -p" + s + "'] }",
		"exec { '/usr/bin/mysql -u git -p" + s + "': creates => '/x' }\n  exec { '/usr/bin/mysql -u git -p" + s + "': creates => '/y' }",
		"exec { 'k': command => '/usr/bin/docker run img mysql -p" + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/docker run --weird x img mysql -p" + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/sudo --user git mysql -p" + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/sudo --chroot git mysql -p" + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/docker run git -p" + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/mysql -p/" + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/sshpass -p /" + s + " ssh h', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/unzip -P " + s + " /a.zip', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/zip -P " + s + " /a.zip /b', creates => '/x' }",
		"exec { 'k': command => '/opt/mssql-tools/bin/sqlcmd -S h -U sa -P " + s + "', creates => '/x' }",
		"exec { 'k': command => '/opt/app/setup --dbpass " + s + "', creates => '/x' }",
		"exec { 'k': command => '/opt/app/setup --rootpass=" + s + "', creates => '/x' }",
		"exec { 'k': command => '/opt/app/setup --rootpw " + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/openssl enc -aes256 -k " + s + " -in /a -out /b', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/openssl pkcs12 -in /a -pass pass:" + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/lftp -u bob," + s + " h', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/http -a bob:" + s + " h/x', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/https --auth bob:" + s + " h/x', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/redis-cli config set requirepass " + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/redis-cli config set masterauth " + s + "', creates => '/x' }",
		// The fifth: commands another program runs are read as their own.
		"exec { 'k': command => '/usr/bin/find /srv -name x -exec mysql -p" + s + " -e y \\\\;', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/ssh host find / -exec mysql -p" + s + " \\\\;', creates => '/x' }",
		"exec { '/usr/bin/find /srv -exec mysql -p" + s + " +': creates => '/x' }\n  exec { '/usr/bin/find /srv -exec mysql -p" + s + " +': creates => '/y' }",
		"exec { 'k': command => \"/usr/bin/git -c core.sshCommand='sshpass -p" + s + " ssh' clone h:r /srv/r\", creates => '/x' }",
		"exec { 'k': command => \"/bin/tar -xf a.tar --to-command='mysql -p" + s + "'\", creates => '/x' }",
		"exec { 'k': command => \"/usr/sbin/runuser -l git -c 'mysql -p" + s + " -e y'\", creates => '/x' }",
		"exec { 'k': command => \"/usr/sbin/runuser -u git -- mysql -p" + s + "\", creates => '/x' }",
		"exec { 'k': command => \"/bin/su - git -c 'mysql -p" + s + "'\", creates => '/x' }",
		"exec { 'k': command => '/opt/mssql-tools/bin/bcp t out /x -S h -U sa -P " + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/aws configure set aws_secret_access_key " + s + "', creates => '/x' }",
		"exec { 'k': command => '/usr/bin/aws configure set aws_session_token " + s + "', creates => '/x' }",
		"exec { 'k': command => \"/usr/bin/rsync -a -e 'ssh -o ProxyCommand=\\\"sshpass -p" + s + " ssh j\\\"' /a h:/b\", creates => '/x' }",
		// The sixth: -o names an ssh option only for ssh, scp and sftp.
		"exec { 'k': command => '/bin/mount -t cifs -o user=admin%" + s + " //h/s /mnt', creates => '/x' }",
		"exec { 'k': command => '/bin/mount -t cifs -o username=a,password=" + s + " //h/s /mnt', creates => '/x' }",
		"exec { 'k': command => '/bin/mount -o PasswordAuthentication=" + s + " /a /b', creates => '/x' }",
		"exec { 'k': command => '/bin/mount -t cifs -o credentials=/etc/c,password=" + s + " //h/s /mnt', creates => '/x' }",
		// The seventh: an option's name is what's after the last comma.
		"exec { 'k': command => '/bin/mount -t cifs -o rw,user=admin%" + s + " //h/s /mnt', creates => '/x' }",
		"exec { 'k': command => '/bin/mount -t cifs -o vers=3.0,username=admin%" + s + " //h/s /mnt', creates => '/x' }",
		"exec { 'k': command => '/sbin/mount.cifs //h/s /mnt -o uid=app,user=admin%" + s + ",rw', creates => '/x' }",
		"exec { '/bin/mount -t cifs -o rw,user=admin%" + s + " //h/s /mnt': creates => '/x' }\n  exec { '/bin/mount -t cifs -o rw,user=admin%" + s + " //h/s /mnt': creates => '/y' }",
		// The eighth: an option attached to its short flag.
		"exec { 'k': command => '/bin/mount -t cifs -ouser=admin%" + s + " //h/s /mnt', creates => '/x' }",
		"exec { 'k': command => '/bin/mount -t cifs -ousername=a%" + s + " //h/s /mnt', creates => '/x' }",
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

// TestExecCommonCommandsConvert holds credential to what it mustn't send
// to review: common commands whose flags look like a secret's and aren't.
func TestExecCommonCommandsConvert(t *testing.T) {
	for _, cmd := range []string{
		"/bin/mkdir -p /srv/app",
		"/usr/bin/sudo -u app /bin/mkdir -p /srv/app",
		"/bin/sh -c 'mkdir -p /srv/app'",
		"/usr/bin/find / -perm -4000 -path /proc -prune -o -print",
		"/usr/bin/systemctl show -p ActiveState nginx",
		"/usr/sbin/sysctl -p",
		"/usr/bin/patch -p1 -i /srv/fix.patch",
		"/bin/netstat -plnt",
		"/usr/bin/ss -p",
		"/usr/bin/journalctl -p err",
		"/usr/bin/openssl req -new -key /etc/ssl/s.key -out /etc/ssl/s.csr",
		"/usr/bin/wget --passive-ftp -O /srv/x ftp://h/x",
		"/usr/bin/git commit --author=ci -m x",
		"/usr/bin/rsync -au host:/a /b",
		"/bin/date -u +%H:%M",
		"/usr/bin/docker run -d -p 80:80 nginx",
		"/usr/bin/ssh -p 22 h true",
		"/usr/bin/curl -fsSL https://example.com/x -o /srv/x",
		"/usr/bin/podman login --password-stdin r",
		"/usr/bin/tool --password-file /etc/pw",
		"/bin/tar -xpf /srv/a.tar -C /srv",
		"/bin/cp -p /a /b",
		"/usr/bin/psql -h db -p 5432 -c x",
		"/usr/bin/pg_dump -p 5432 app",
		"/usr/sbin/iptables -A INPUT -p tcp --dport 22 -j ACCEPT",
		"/usr/sbin/ip6tables -A INPUT -p tcp -j ACCEPT",
		"/usr/sbin/semanage port -a -t http_port_t -p tcp 8080",
		"/usr/bin/lsof -p 1",
		"/usr/bin/firewall-cmd --add-port=80/tcp -p",
		"/usr/sbin/nft -p list ruleset",
		"/usr/bin/docker run -d --name web -p 80:80 nginx",
		"/usr/bin/docker run --rm img mkdir -p /x",
		"/usr/bin/gpg --recv-key ABCD",
		"/usr/bin/gpg --recv-keys ABCD",
		"/usr/bin/createdb -p 5432 app",
		"/usr/bin/ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PasswordAuthentication=no h true",
		"/usr/bin/scp -o IdentityFile=/root/.ssh/id -o ConnectTimeout=5 /a h:/b",
		"/usr/bin/rsync -a -e 'ssh -o StrictHostKeyChecking=no -p 2222' /a h:/b",
		"/usr/bin/rsync -a -e \"ssh -p 2222\" /a h:/b",
		"if [ ! -d /srv/a ]; then mkdir -p /srv/a; fi",
		"while true; do mkdir -p /srv/a; done",
		"/usr/bin/ssh-keyscan -p 2222 h",
		"/usr/bin/find /srv -name x -exec chmod 0644 {} \\;",
		"/usr/sbin/runuser -l app -c 'mkdir -p /srv/a'",
		"/usr/bin/aws configure set region us-east-1",
		"/bin/mount -t cifs -o credentials=/etc/c //h/s /mnt",
		"/bin/mount -t cifs -o credentials=/etc/c,uid=app //h/s /mnt",
		"/bin/mount -o remount,rw /",
		"/bin/mount -oremount,rw /",
		"/usr/bin/java -Dfile.encoding=UTF-8 -jar /srv/app.jar",
		"/bin/mount -t nfs -o rw,user,noauto h:/s /mnt",
		"/usr/bin/ssh -oStrictHostKeyChecking=no -oUserKnownHostsFile=/dev/null h true",
		"/usr/bin/rsync -a -e 'ssh -oStrictHostKeyChecking=no' /a h:/b",
	} {
		if credential(cmd) {
			t.Errorf("%s goes to review", cmd)
		}
	}
}

// TestExecPortLikePasswords holds credential to a -p whose value looks
// like a number or a path, which only a program in program position that
// takes one that way makes safe.
func TestExecPortLikePasswords(t *testing.T) {
	for _, cmd := range []string{"/usr/bin/mysql -uroot -p12", "/usr/bin/mysql -p/x", "/usr/bin/sshpass -p /x ssh h", "/usr/bin/psql -U git -pgit", "/usr/bin/patch -pX"} {
		if !credential(cmd) {
			t.Errorf("%s converts", cmd)
		}
	}
}

// TestCredentialBounded holds credential to linear work on commands
// within commands, such as find -exec find ..., and to review past its
// depth.
func TestCredentialBounded(t *testing.T) {
	linear(t, "find -exec", func(n int) { credential("/usr/bin/find /srv" + strings.Repeat(" -exec find", n)) }, 250)
	if !credential("/usr/bin/find /srv" + strings.Repeat(" -exec find", 1000)) {
		t.Error("1,000 nested finds convert, past the depth cap")
	}
	if credential("/usr/bin/find /srv" + strings.Repeat(" -exec find", maxDepth)) {
		t.Error("finds as deep as the cap go to review")
	}
	if !credential("/usr/bin/find /srv" + strings.Repeat(" -exec find", maxDepth+1)) {
		t.Error("finds deeper than the cap convert")
	}
	linear(t, "nohup", func(n int) { credential(strings.Repeat("/usr/bin/nohup ", n) + "/bin/true") }, 12_500)
	linear(t, "sudo -u", func(n int) { credential(strings.Repeat("/usr/bin/sudo -u a ", n) + "/bin/true") }, 7_500)
	if !credential(strings.Repeat("a ", maxCheckWords+1)) {
		t.Error("more words than the cap convert")
	}
}

// linear fails when f(4n) takes much more than four times f(n). It
// compares f with itself on the same machine, so a busy runner slows both
// sides alike: a quadratic shape takes about 16 times as long, linear
// about 4. Each side keeps its fastest of three runs, and a 4n run under
// 50 ms passes, since timings that short are mostly noise.
func linear(t *testing.T, name string, f func(n int), n int) {
	t.Helper()
	linearInto(t, name, f, n)
}

func linearInto(t interface{ Errorf(string, ...any) }, name string, f func(n int), n int) {
	best := func(n int) time.Duration {
		d := time.Duration(1<<63 - 1)
		for range 3 {
			start := time.Now()
			f(n)
			d = min(d, time.Since(start))
		}
		return d
	}
	small, big := best(n), best(4*n)
	if big > 50*time.Millisecond && big > 8*small {
		t.Errorf("%s: %d took %s, %d took %s, more than 8 times as long", name, n, small, 4*n, big)
	}
}
