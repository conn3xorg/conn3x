// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// Each way a refresh converts, and each reason one stays for review.
func TestRefreshCases(t *testing.T) {
	const file = "file { '/etc/x': content => 'x', mode => '0644' }\n  "
	const at = "review Service[s] modules/a/manifests/init.pp:3 "
	const atExec = "review Exec[e] modules/a/manifests/init.pp:3 "
	for _, c := range []struct{ name, body, want string }{
		// The summary lists steps, then reviews, so want holds a prefix of it.
		{"restart", file + "service { 's': ensure => running, subscribe => File['/etc/x'] }",
			"notify = [handler.service_s]|action = \"restart\""},
		{"reload", file + "service { 's': ensure => running, restart => '/usr/bin/systemctl reload s', subscribe => File['/etc/x'] }",
			"action = \"reload\""},
		{"reload of the unit", file + "service { 's': ensure => true, restart => 'systemctl reload s.service', hasrestart => false, subscribe => File['/etc/x'] }",
			"action = \"reload\""},
		{"hasrestart", file + "service { 's': ensure => running, hasrestart => true, subscribe => File['/etc/x'] }",
			"action = \"restart\""},
		{"no ensure", file + "service { 's': enable => true, subscribe => File['/etc/x'] }",
			"enabled = true|action = \"try-restart\""},
		{"no ensure or enable", file + "service { 's': subscribe => File['/etc/x'] }",
			"handler \"service_s\" {\n    service {\n      name   = \"s\"\n      action = \"try-restart\""},
		{"stopped", file + "service { 's': ensure => stopped, subscribe => File['/etc/x'] }",
			"state = \"stopped\""},
		{"a flush after it", file + "service { 's': ensure => running, subscribe => File['/etc/x'] }\n  package { 'p': }",
			"# Puppet refreshes Service[s] here.\n  flush \"restart_service_s\" {"},
		{"a reload's flush", file + "service { 's': ensure => running, restart => 'systemctl reload s', subscribe => File['/etc/x'] }\n  package { 'p': }",
			"flush \"reload_service_s\""},
		{"two handlers that wait for the end", file + "service { 's': ensure => running, subscribe => File['/etc/x'] }\n  package { 'p': }\n  service { 't': ensure => running, subscribe => File['/etc/x'] }\n  package { 'q': }",
			"Puppet refreshes the service at this point in the run; the handler runs at the next flush, or once every step is done, since a flush here would also run the handler of Service[t] early."},
		{"a flush runs a late handler", file + "service { 's': ensure => running, subscribe => File['/etc/x'] }\n  package { 'p': }\n  service { 't': ensure => running, subscribe => File['/etc/x'] }\n  package { 'q': }",
			"# Puppet refreshes Service[t] here. The flush also runs the handler of Service[s], which Puppet refreshed earlier.\n  flush \"restart_service_t\""},
		{"two execs with no step between", file + "exec { 'e': command => '/bin/a', refreshonly => true, subscribe => File['/etc/x'] }\n  exec { 'f': command => '/bin/b', refreshonly => true, subscribe => File['/etc/x'] }\n  package { 'p': }",
			"# Puppet refreshes Exec[e] and Exec[f] here.\n  flush \"run_exec_f\""},
		{"refreshonly", file + "exec { 'e': command => '/bin/a', refreshonly => true, subscribe => File['/etc/x'] }",
			"handler \"exec_e\" {\n    command {\n      command = \"cd / || exit; /bin/a\"\n    }\n  }"},
		{"refreshonly as text", file + "exec { 'e': command => '/bin/a', refreshonly => 'true', subscribe => File['/etc/x'] }",
			"handler \"exec_e\""},
		{"refreshonly guards", file + "exec { 'e': command => '/bin/a', refreshonly => true, creates => '/c', unless => '/bin/u', onlyif => ['/bin/o1', '/bin/o2'], cwd => '/srv', subscribe => File['/etc/x'] }",
			`command = "cd /srv || exit; if [ -e /c ] || /bin/sh -c /bin/u || ! ( /bin/sh -c /bin/o1 && /bin/sh -c /bin/o2 ); then exit 0; fi; /bin/a"`},
		{"refreshonly as a user with a guard", file + "exec { 'e': command => '/bin/a', refreshonly => true, user => 'app', unless => '/bin/u', path => '/bin', environment => ['A=1'], subscribe => File['/etc/x'] }",
			"user    = \"app\"\n      environment = {\n        A    = \"1\"\n        PATH = \"/bin\""},
		{"refreshonly tries", file + "exec { 'e': command => '/bin/a', refreshonly => true, tries => 3, try_sleep => 2, subscribe => File['/etc/x'] }",
			"handler \"exec_e\" {\n    retry {\n      attempts = 3\n      delay    = \"2s\""},
		{"refreshonly false", "exec { 'e': command => '/bin/a', refreshonly => false, creates => '/c' }", "step exec_e\n"},
		{"refreshonly notes", file + "exec { 'e': command => '/bin/a', refreshonly => true, tries => 2, unless => '/bin/u', subscribe => File['/etc/x'] }",
			"note Exec[e] " + handlerRetryNote + "|note Exec[e] " + asHandler.Replace(missingNote) + "|note Exec[e] " + firstHandler},

		{"a defined type that notifies", "a::d { 'x': notify => Service['s'] }\n  service { 's': ensure => running }",
			"notify = [handler.service_s]|action = \"restart\""},
		{"a refresh of a defined type", file + "a::e { 'y': subscribe => File['/etc/x'] }",
			"notify = [handler.service_y]|action = \"restart\""},

		{"a refreshed package that refreshes", file + "~> package { 'p': } ~> service { 's': ensure => running }",
			"review Package[p] modules/a/manifests/init.pp:3 is refreshed by a relationship at modules/a/manifests/init.pp line 2 and refreshes another resource, and Puppet passes a refresh on through a package, as OpenVox did through a package, an exec and a service, which neither a step nor a handler can\n" + at + "is refreshed by Package[p], which has no step"},
		{"a refreshed package that refreshes through a class", file + "~> Class['a::k'] ~> service { 's': ensure => running }\n  contain a::k",
			"review Package[k] modules/a/manifests/k.pp:2 is refreshed by a relationship at modules/a/manifests/init.pp line 2 and refreshes another resource|" + at + "is refreshed by Package[k], which has no step"},
		{"a refreshed file that refreshes", file + "~> file { '/etc/y': content => 'y', mode => '0644' } ~> service { 's': ensure => running }",
			"step \"file_etc_y\" {\n    file {\n      path    = \"/etc/y\"\n      content = \"y\"\n      mode    = \"0644\"\n    }\n    notify = [handler.service_s]|action = \"restart\""},
		{"a refreshonly exec through an empty class with another attribute", "contain a::empty\n  exec { 'e': command => '/bin/a', refreshonly => true, bogus => 1, subscribe => Class['a::empty'] }",
			atExec + "sets bogus, which the converter doesn't convert\n"},
		{"a refreshonly exec through an empty class with a secret", "contain a::empty\n  exec { 'e': command => '/usr/bin/mysql --password=hunter2', refreshonly => true, subscribe => Class['a::empty'] }",
			atExec + "sets command to a value that holds a secret"},
		{"a chain with what a class left for review may declare", file + "File['/etc/x'] ~> Service['s']\n  include a::r",
			"review File[/etc/x] modules/a/manifests/init.pp:2 is in a relationship at modules/a/manifests/init.pp line 3 that names Service[s], which isn't in the catalog, which a class left for review may declare\n"},
		{"a refreshonly exec refreshed through an empty class", "contain a::empty\n  exec { 'e': command => '/bin/a', refreshonly => true, subscribe => Class['a::empty'] }",
			"note Exec[e] " + neverRuns + "\n"},
		{"a service refreshed through an empty class", "contain a::empty\n  service { 's': ensure => running, subscribe => Class['a::empty'] }",
			"step service_s\n"},
		{"a bare service refreshed through an empty class", "contain a::empty\n  service { 's': subscribe => Class['a::empty'] }",
			at + "sets neither ensure nor enable, and what refreshes it holds no resource"},

		{"one name across types in a refresh", file + "~> user { 'app': ensure => present }\n  group { 'app': ensure => present, subscribe => File['/etc/x'] }\n  service { 'app': ensure => running, subscribe => [File['/etc/x'], User['app'], Group['app']] }\n  exec { 'app': command => '/bin/a', refreshonly => true, subscribe => File['/etc/x'] }",
			"step \"user_app\"|step \"group_app\"|step \"service_app\"|handler \"service_app\"|handler \"exec_app\"|notify = [handler.service_app, handler.exec_app]"},

		// One title at top level and in a branch on facts: the one declared
		// first keeps the reference, as a title never takes it from a title.
		{"a title at top level, then in a branch", "package { 'x': ensure => installed }\n  if $facts['os']['family'] == 'RedHat' { package { 'x': ensure => latest } }\n  service { 's': ensure => running, subscribe => Package['x'] }",
			"review Package[x] modules/a/manifests/init.pp:2 has the title or name of another resource, and one of them is in a branch on facts|review Package[x] modules/a/manifests/init.pp:3 has the title or name"},
		{"a title in a branch, then at top level", "if $facts['os']['family'] == 'RedHat' { package { 'x': ensure => latest } }\n  package { 'x': ensure => installed }\n  service { 's': ensure => running, subscribe => Package['x'] }",
			"review Package[x] modules/a/manifests/init.pp:2 has the title or name of another resource, and one of them is in a branch on facts|review Package[x] modules/a/manifests/init.pp:3 has the title or name|review Service[s] modules/a/manifests/init.pp:4 is in a relationship at modules/a/manifests/init.pp line 4 with a resource in a branch on facts"},
		{"a path in a branch, then at top level", "if $facts['os']['family'] == 'RedHat' { file { 'a': path => '/etc/x', content => 'a' } }\n  file { 'b': path => '/etc/x/', content => 'b' }",
			"review File[a] modules/a/manifests/init.pp:2 has the title or name of another resource|review File[b] modules/a/manifests/init.pp:3 has the title or name of another resource"},
		{"a name in two branches", "if $facts['os']['family'] == 'RedHat' { package { 'a': name => 'p' } } else { package { 'b': name => 'p' } }\n  package { 'c': }",
			"review Package[a] modules/a/manifests/init.pp:2 has the title or name|review Package[b] modules/a/manifests/init.pp:2 has the title or name|step \"package_c\""},
		{"a package with a provider found by name", "package { 'a': name => 'b', provider => gem }\n  service { 's': ensure => running, subscribe => Package['b'] }",
			"review Package[a] modules/a/manifests/init.pp:2 sets provider|" + at + "is refreshed by Package[a], which has no step"},
		{"a file's path spelled another way", file + "package { 'p': require => File['/etc/x/'] }",
			"review Package[p] modules/a/manifests/init.pp:3 has a relationship that names File[/etc/x/], which the converter doesn't find, though Puppet may, " + mayFind + "\n"},
		{"a chain to a file's path spelled another way", file + "File['/etc/x//'] -> package { 'p': }",
			"step file_etc_x\nreview Package[p] modules/a/manifests/init.pp:3 is in a relationship at modules/a/manifests/init.pp line 3 that names File[/etc/x//], which the converter doesn't find, though Puppet may"},
		{"an alias", "package { 'q': alias => 'other' }\n  package { 'p': require => Package['other'] }",
			"has a relationship that names Package[other], which the converter doesn't find, though Puppet may"},
		{"a defined type's name", "a::d { 'i': name => 'n' }\n  package { 'p': require => A::D['n'] }",
			"has a relationship that names A::D[n], which the converter doesn't find, though Puppet may"},
		{"nothing by that name", "package { 'p': require => File['/nowhere'] }",
			"names File[/nowhere], which isn't in the catalog, so Puppet refuses the catalog"},

		{"restart command", file + "service { 's': ensure => running, restart => '/usr/sbin/service s restart', subscribe => File['/etc/x'] }",
			at + "has a restart command other than systemctl reload of the service, which the converter doesn't convert\n"},
		{"reload of another unit", file + "service { 's': ensure => running, restart => 'systemctl reload t', subscribe => File['/etc/x'] }",
			at + "has a restart command other than systemctl reload"},
		{"reload without ensure", file + "service { 's': restart => 'systemctl reload s', subscribe => File['/etc/x'] }",
			at + "has a restart command and no ensure"},
		{"hasrestart not a boolean", file + "service { 's': ensure => running, hasrestart => 'yes', subscribe => File['/etc/x'] }",
			at + "sets hasrestart to something other than true or false\n"},
		{"restart when nothing refreshes it", "package { 'p': }\n  service { 's': ensure => running, restart => 'systemctl reload s' }",
			at + "sets restart, which the converter doesn't convert\n"},
		{"a refreshed service that refreshes", file + "service { 's': ensure => running, subscribe => File['/etc/x'] }\n  package { 'p': subscribe => Service['s'] }",
			at + "is refreshed by a relationship at modules/a/manifests/init.pp line 3 and refreshes another resource when Puppet restarts it, and a handler can't notify\n"},
		{"a notifier left for review", "package { 'p': ensure => purged }\n  service { 's': ensure => running, subscribe => Package['p'] }",
			at + "is refreshed by Package[p], which has no step in the circuit to notify its handler\n"},
		{"a notifier with only a handler", file + "exec { 'e': command => '/bin/a', refreshonly => true, subscribe => File['/etc/x'], notify => Service['s'] }\n  service { 's': ensure => running }",
			atExec + "has refreshonly and refreshes another resource when it runs, and a handler can't notify\n"},
		{"refreshonly bad", "exec { 'e': command => '/bin/a', refreshonly => 'yes' }",
			"review Exec[e] modules/a/manifests/init.pp:2 sets refreshonly to something other than true or false\n"},
		{"refreshonly secret", file + "exec { 'e': command => '/usr/bin/mysql --password=hunter2', refreshonly => true, subscribe => File['/etc/x'] }",
			atExec + "sets command to a value that holds a secret, which isn't shown"},
		{"refreshonly secret env", file + "exec { 'e': command => '/bin/a', refreshonly => true, environment => ['DB_PASSWORD=x'], subscribe => File['/etc/x'] }",
			atExec + "has a command or guard that may pass a secret on its command line"},
		{"refreshonly unqualified", file + "exec { 'e': command => 'a', refreshonly => true, subscribe => File['/etc/x'] }",
			"review Class[a] modules/a/manifests/init.pp:3 Exec[e] has \"a\" to run, which isn't fully qualified"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"a/manifests/init.pp": "class a {\n  " + c.body + "\n}\n",
				"a/manifests/d.pp":     "define a::d {\n  file { \"/etc/${title}.conf\": content => 'x', mode => '0644' }\n}\n",
				"a/manifests/e.pp":     "define a::e {\n  service { $title: ensure => running }\n}\n",
				"a/manifests/k.pp":     "class a::k {\n  package { 'k': }\n}\n",
				"a/manifests/empty.pp": "class a::empty {\n}\n",
				"a/manifests/r.pp":     "class a::r {\n  service { 's': ensure => running }\n  each([1]) |$x| { }\n}\n"}
			res, err := convertFiles(t, files)
			if err != nil {
				t.Fatal(err)
			}
			got := string(res.HCL) + summary(t, files)
			for _, w := range strings.Split(c.want, "|") {
				if !strings.Contains(got, w) {
					t.Errorf("no %q in:\n%s", w, got)
				}
			}
		})
	}
}

// A value Hiera sets per host never reaches a handler: a refreshonly
// exec takes none, nor does a service's restart or name, and a service
// whose ensure differs by host makes a handler on some hosts only, so it
// stays for review; one whose every value makes the same step and
// handler converts, the handler reading nothing per host.
func TestRefreshPerHost(t *testing.T) {
	const file = "file { '/etc/x': content => 'x', mode => '0644' }\n  "
	for _, c := range []struct{ name, pp, data, want string }{
		{"exec command", "class a ($v = '/bin/a') {\n  " + file + "exec { 'e': command => $v, refreshonly => true, subscribe => File['/etc/x'] }\n}\n",
			"a::v: /bin/b\n", "Exec[e] sets command to a value that reads $v, which Hiera sets per host"},
		{"exec guard", "class a ($v = '/bin/u') {\n  " + file + "exec { 'e': command => '/bin/a', unless => $v, refreshonly => true, subscribe => File['/etc/x'] }\n}\n",
			"a::v: /bin/w\n", "Exec[e] sets unless to a value that reads $v, which Hiera sets per host"},
		{"exec environment", "class a ($v = 'A=1') {\n  " + file + "exec { 'e': command => '/bin/a', environment => [$v], refreshonly => true, subscribe => File['/etc/x'] }\n}\n",
			"a::v: A=2\n", "Exec[e] sets environment to a value that reads $v, which Hiera sets per host"},
		{"exec user", "class a ($v = 'app') {\n  " + file + "exec { 'e': command => '/bin/a', user => $v, refreshonly => true, subscribe => File['/etc/x'] }\n}\n",
			"a::v: web\n", "Exec[e] sets user to a value that reads $v, which Hiera sets per host"},
		{"service restart", "class a ($v = 'systemctl reload s') {\n  " + file + "service { 's': ensure => running, restart => $v, subscribe => File['/etc/x'] }\n}\n",
			"a::v: systemctl reload t\n", "Service[s] sets restart to a value that reads $v, which Hiera sets per host"},
		{"service ensure", "class a ($v = 'running') {\n  " + file + "service { 's': ensure => $v, subscribe => File['/etc/x'] }\n}\n",
			"a::v: stopped\n", "Service[s] takes ensure from Hiera's a::v, which differs by host, and the step differs by host in more than that value"},
		{"service ensure, the same step", "class a ($v = 'running') {\n  " + file + "service { 's': ensure => $v, subscribe => File['/etc/x'] }\n}\n",
			"a::v: 'true'\n", "handler \"service_s\" {\n    service {\n      name   = \"s\"\n      action = \"restart\""},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := convertRepo(t, map[string]string{"hiera.yaml": lookupHiera, "modules/a/manifests/init.pp": c.pp, "data/nodes/web1.yaml": c.data})
			if err != nil {
				t.Fatal(err)
			}
			all := string(res.HCL)
			for _, is := range append(res.Review, res.Notes...) {
				all += "\n" + is.Task + " " + is.Reason
			}
			if !strings.Contains(all, c.want) {
				t.Errorf("no %q in:\n%s", c.want, all)
			}
			// No handler reads host data, and none is written for review.
			h := string(res.HCL)
			if i := strings.Index(h, "\n  handler "); i >= 0 && (strings.Contains(h[i:], "hostdata") || strings.Contains(h[i:], hostPrefix)) {
				t.Errorf("a handler reads host data:\n%s", h)
			}
			if c.name != "service ensure, the same step" && strings.Contains(h, "handler \"") {
				t.Errorf("a handler is written:\n%s", h)
			}
		})
	}
}

// TestAliasMatchesOpenVox holds the converter to alias.openvox.json: a
// reference by the namevar finds a resource of every converted type but
// exec, whose reference by command Puppet refuses the catalog for; and an
// exec titled with another's command is the one a reference by that
// title reaches, as OpenVox ran it, not the other.
func TestAliasMatchesOpenVox(t *testing.T) {
	b, err := os.ReadFile("testdata/alias.openvox.json")
	if err != nil {
		t.Fatal(err)
	}
	var ov map[string]json.RawMessage
	if err := json.Unmarshal(b, &ov); err != nil {
		t.Fatal(err)
	}
	types := 0
	for class, raw := range ov {
		if class == "alias::refresh" {
			continue
		}
		if class == "alias::name_first" || class == "alias::title_first" {
			// A title wins over another's name, whichever comes first.
			var rec struct{ Order []string }
			if err := json.Unmarshal(raw, &rec); err != nil {
				t.Fatalf("%s: %s", class, raw)
			}
			c, err := compileClass("testdata/alias", class, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range c.sorted {
				got = append(got, r.ref())
			}
			c.root.Close()
			if !slices.Equal(got, rec.Order) {
				t.Errorf("%s: the converter orders %q, OpenVox %q", class, got, rec.Order)
			}
			continue
		}
		types++
		var rec struct{ Found bool }
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatalf("%s: %s", class, raw)
		}
		res, err := ConvertClass("testdata/alias", class)
		if err != nil {
			t.Fatal(err)
		}
		refused := false
		for _, r := range res.Review {
			refused = refused || strings.Contains(r.Reason, "which isn't in the catalog, so Puppet refuses the catalog")
		}
		if refused == rec.Found {
			t.Errorf("%s: OpenVox found the resource %v; review %v", class, rec.Found, res.Review)
		}
	}
	if types != 11 {
		t.Errorf("alias.openvox.json has %d types", types)
	}
	var runs []struct {
		Name string
		OK   bool
		Log  []string
	}
	if err := json.Unmarshal(ov["alias::refresh"], &runs); err != nil {
		t.Fatal(err)
	}
	for _, r := range runs {
		if !r.OK || !slices.Equal(r.Log, []string{"titled", "titled"}) {
			t.Errorf("%s: OpenVox ran %v", r.Name, r)
		}
	}
	res, err := ConvertClass("testdata/alias", "alias::refresh")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range res.Review {
		got[r.Task] = r.Reason
	}
	if !strings.Contains(got["Exec[one]"], "nothing refreshes it, so Puppet never runs it") || !strings.Contains(got["Exec[/bin/echo one >> /srv/conn3x-fixture/log]"], "without refreshonly") || strings.Contains(string(res.HCL), "handler \"") {
		t.Errorf("review %v:\n%s", res.Review, res.HCL)
	}
}

// The repro from the scan: a file refreshes the exec titled with another's
// command, not the other; and a relationship of the titled exec orders it,
// not the other.
func TestExecTitleNotCommand(t *testing.T) {
	res, err := convertFiles(t, map[string]string{"a/manifests/init.pp": "class a {\n  file { '/etc/x': content => 'x', mode => '0644' }\n  exec { 'one': command => '/bin/a', refreshonly => true }\n  exec { '/bin/a': command => '/bin/zzz', creates => '/d', subscribe => File['/etc/x'] }\n}\n"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 2 || !strings.Contains(res.Review[0].Reason+res.Review[1].Reason, "without refreshonly") || strings.Contains(string(res.HCL), "handler.exec_one") {
		t.Errorf("review %v:\n%s", res.Review, res.HCL)
	}
	got := summary(t, map[string]string{"a/manifests/init.pp": "class a {\n  exec { 'one': command => '/bin/a', creates => '/c' }\n  package { 'p': }\n  exec { '/bin/a': command => '/bin/zzz', creates => '/d', before => Package['p'] }\n}\n"})
	if !strings.HasPrefix(got, "step exec_one\nstep exec_bin_a\nstep package_p\n") {
		t.Errorf("got:\n%s", got)
	}
	// A package titled with another's name is the one its title reaches,
	// declared after the other or before it.
	for _, pkgs := range []string{"package { 'a': name => 'b' }\n  package { 'b': name => 'zzz' }", "package { 'b': name => 'zzz' }\n  package { 'a': name => 'b' }"} {
		res, err := convertFiles(t, map[string]string{"a/manifests/init.pp": "class a {\n  " + pkgs + "\n  service { 's': ensure => running, subscribe => Package['b'] }\n}\n"})
		if err != nil {
			t.Fatal(err)
		}
		if h := string(res.HCL); len(res.Review) > 0 || !strings.Contains(h, "name = \"zzz\"\n    }\n    notify = [handler.service_s]") || strings.Contains(h, "name = \"b\"\n    }\n    notify") {
			t.Errorf("%q: review %v:\n%s", pkgs, res.Review, h)
		}
	}
	got = summary(t, map[string]string{"a/manifests/init.pp": "class a {\n  exec { 'one': command => '/bin/a', creates => '/c' }\n  package { 'p': require => Exec['/bin/a'] }\n}\n"})
	if !strings.Contains(got, "names Exec[/bin/a], which isn't in the catalog, so Puppet refuses the catalog") {
		t.Errorf("got:\n%s", got)
	}
}
