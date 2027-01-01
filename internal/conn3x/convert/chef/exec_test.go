// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"fmt"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// execute and bash, as the command steps they write, every value in them
// escaped for HCL. Each guard runs in a sh -c of its own, as in Chef.
func TestCommands(t *testing.T) {
	for _, c := range []struct{ name, recipe, want string }{
		{"name is the command", "execute 'make install' do\n  creates '/usr/local/bin/app'\nend", `step "execute_line_1" {
    command {
      command = "cd / || exit; make install"
      creates = "/usr/local/bin/app"
    }
  }`},
		{"command, cwd, user, environment", "execute 'build' do\n  command 'make'\n  cwd '/srv/app'\n  user 'app'\n  environment 'PREFIX' => '/usr/local', 'CC' => 'cc'\n  returns 0\n  creates '/usr/local/bin/app'\nend", `command = "cd /srv/app || exit; make"
      creates = "/usr/local/bin/app"
      user    = "app"
      environment = {
        CC     = "cc"
        PREFIX = "/usr/local"
      }`},
		{"escaped", "execute 'esc' do\n  command \"echo ${HOME} %{x} \\\"q\\\"\\nnext\"\n  cwd '/srv/${a}%{b}'\n  environment 'A' => '${x}%{y}\"'\n  not_if 'test \"${HOME}\" = \"%{x}\"'\nend", `command = "cd '/srv/$${a}%%{b}' || exit; echo $${HOME} %%{x} \"q\"\nnext"
      unless  = "cd / || exit; ( cd '/srv/$${a}%%{b}' || exit; sh -c 'test \"$${HOME}\" = \"%%{x}\"' )"
      environment = {
        A = "$${x}%%{y}\""
      }`},
		{"bash heredoc", "bash 'script' do\n  code <<-EOH\n    set -u\n    echo \"it's ${HOME}\"\n  EOH\n  not_if 'false'\nend", `command = "cd / || exit; bash -c '    set -u\n    echo \"it'\\''s $${HOME}\"\n'"`},
		{"guard quoting", "execute 'x' do\n  not_if \"test 'a b' = \\\"a b\\\" # same\"\nend", `unless  = "cd / || exit; sh -c 'test '\\''a b'\\'' = \"a b\" # same'"`},
		{"guard lines", "execute 'x' do\n  not_if \"true\\nfalse\"\nend", `unless  = "cd / || exit; sh -c 'true\nfalse'"`},
		{"guard cwd", "execute 'x' do\n  not_if 'test -e x', cwd: '/srv/a b'\nend", `unless  = "cd / || exit; ( cd '/srv/a b' || exit; sh -c 'test -e x' )"`},
		{"guard_interpreter bash", "bash 'x' do\n  code 'true'\n  cwd '/srv'\n  guard_interpreter :bash\n  not_if 'test -e y'\nend", `unless  = "cd / || exit; ( cd /srv || exit; bash -c 'test -e y' )"`},
		{"guard_interpreter execute", "execute 'x' do\n  guard_interpreter :execute\n  not_if 'true'\nend", `unless  = "cd / || exit; sh -c true"`},
		// With :default, the guards run as root, as the unless does.
		{"default interpreter user", "execute 'x' do\n  user 'app'\n  guard_interpreter :default\n  not_if 'true'\nend", `user    = "app"`},
		{"bash user", "bash 'x' do\n  code 'true'\n  user 'app'\n  not_if 'true'\nend", `user    = "app"`},
		{"same environment", "execute 'x' do\n  environment 'G' => '1'\n  guard_interpreter :default\n  not_if 'test \"$G\" = 1', environment: { 'G' => '1' }\nend", `unless  = "cd / || exit; sh -c 'test \"$G\" = 1'"`},
		{"replaced environment", "execute 'x' do\n  environment 'G' => '1'\n  not_if 'true', environment: { 'G' => '1' }\nend", `unless  = "cd / || exit; sh -c true"`},
		{"creates and guards", "execute 'x' do\n  creates '/a'\n  not_if 'false'\n  only_if 'true'\n  only_if 'true'\nend", `unless  = "cd / || exit; ! ( sh -c true && sh -c true ) || sh -c false || [ -e /a ]"`},
		{"one only_if", "execute 'x' do\n  not_if 'false'\n  only_if 'true'\nend", `unless  = "cd / || exit; ! sh -c true || sh -c false"`},
		{"nothing", "execute 'x' do\n  command 'make'\n  timeout 10\n  action :nothing\nend", "execute[…], does nothing unless notified"},
		{"no actions", "bash 'x' do\n  action []\nend", "bash[…], does nothing unless notified"},
		{"run", "execute 'x' do\n  action :run\n  creates '/a'\nend", `creates = "/a"`},
		{"notes", "execute 'x' do\n  creates '/a'\nend", "Chef stops the command after 3600 seconds, its default timeout"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe + "\n"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) > 0 || res.Converted != 1 || !strings.Contains(string(res.HCL), c.want) {
				t.Errorf("review %v\n%s", res.Review, res.HCL)
			}
		})
	}
}

// A command's title, often the command itself, and the command are shown
// nowhere but in the command attribute, even with a secret no pattern
// spots in them.
func TestCommandTitleHidden(t *testing.T) {
	for _, recipe := range []string{
		"execute 'mysql -uroot -phunter2 -e \"select 1\"' do\n  creates '/a'\nend",
		"execute 'mysql -uroot -phunter2' do\n  not_if 'false'\n  group 'adm'\nend",
		"execute 'mysql -uroot -phunter2'",
		"bash 'hunter2' do\n  code 'true'\n  creates '/a'\nend",
	} {
		t.Run(recipe, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": recipe + "\n"})
			if err != nil {
				t.Fatal(err)
			}
			var report strings.Builder
			convert.Report(res, &report, false)
			hcl := string(res.HCL)
			if i := strings.Index(hcl, "command = "); i >= 0 {
				end := i + strings.Index(hcl[i:], "\n")
				hcl = hcl[:i] + hcl[end:]
			}
			if strings.Contains(hcl, "hunter2") || strings.Contains(report.String(), "hunter2") || strings.Contains(fmt.Sprint(res.Review, res.Notes), "hunter2") {
				t.Errorf("shown:\n%s\n%s", res.HCL, report.String())
			}
		})
	}
}

func TestCommandReview(t *testing.T) {
	for _, c := range []struct{ name, recipe, want string }{
		{"unguarded", "execute 'apt-get update'", "has no not_if, only_if or creates; Chef runs it on every converge, a command step only once"},
		{"unguarded bash", "bash 'x' do\n  code 'true'\nend", "has no not_if, only_if or creates"},
		{"two actions", "execute 'x' do\n  action [:run, :nothing]\nend", "has actions :run, :nothing, where the converter takes one"},
		{"other action", "execute 'x' do\n  action :start\nend", "has action :start, which the converter doesn't convert"},
		{"empty name", "execute '' do\n  creates '/a'\nend", "has an empty name"},
		{"secret name", "execute 'curl https://u:hunter2@example.com/x' do\n  creates '/a'\nend", "has a name that looks like it holds a secret"},
		{"argv", "execute 'x' do\n  command ['touch', '/a']\n  creates '/a'\nend", "gives command something other than plain text at line 2, such as a list of arguments, which Chef runs with no shell"},
		{"no code", "bash 'x' do\n  creates '/a'\nend", "has no code, which Chef needs"},
		{"code node", "bash 'x' do\n  code node['x']\n  creates '/a'\nend", "reads node['x'] at line 2, which no attribute file or recipe of the run sets"},
		{"empty command", "execute 'x' do\n  command ' '\n  creates '/a'\nend", "has an empty command"},
		{"secret command", "execute 'x' do\n  command 'curl -u deploy:hunter2 https://deploy:hunter2@example.com'\n  creates '/a'\nend", "has a command that looks like it holds a secret"},
		{"secret code", "bash 'x' do\n  code \"git clone https://deploy:hunter2@example.com/r\\n\"\n  creates '/a'\nend", "has a command that looks like it holds a secret"},
		{"relative cwd", "execute 'x' do\n  cwd 'srv'\n  creates '/a'\nend", "gives cwd something other than an absolute, clean path at line 2"},
		{"backslash cwd", "execute 'x' do\n  cwd '/srv\\\\a'\n  creates '/a'\nend", "gives cwd something other than an absolute, clean path at line 2"},
		{"unclean cwd", "execute 'x' do\n  cwd '/srv/../etc'\n  creates '/a'\nend", "gives cwd something other than an absolute, clean path at line 2"},
		{"secret cwd", "execute 'x' do\n  cwd '/srv/ghp_" + strings.Repeat("a", 36) + "hunter2'\n  creates '/a'\nend", "gives cwd a path at line 2 that looks like it holds a secret"},
		{"secret creates", "execute 'x' do\n  creates '/srv/ghp_" + strings.Repeat("a", 36) + "hunter2'\nend", "gives creates a path at line 2 that looks like it holds a secret"},
		{"bad user", "execute 'x' do\n  user 'a b'\n  creates '/a'\nend", "gives user something other than a user's name or uid at line 2"},
		{"numeric user", "execute 'x' do\n  user 1000\n  creates '/a'\nend", "gives user a numeric uid at line 2, which a command step's runuser doesn't take"},
		{"numeric user text", "execute 'x' do\n  user '1000'\n  creates '/a'\nend", "gives user a numeric uid at line 2"},
		{"only only_if", "execute 'x' do\n  only_if 'which docker'\nend", onlyIfOnly},
		{"only only_ifs", "bash 'x' do\n  code 'true'\n  only_if 'true'\n  only_if 'true'\nend", onlyIfOnly},
		{"only_if and a leftover", "execute 'x' do\n  only_if 'true'\n  umask '022'\nend", "sets umask at line 3"},
		{"NUL command", "execute 'x' do\n  command \"a\\0hunter2\"\n  creates '/a'\nend", "has a NUL byte in its command"},
		{"NUL code", "bash 'x' do\n  code \"a\\0hunter2\"\n  creates '/a'\nend", "has a NUL byte in its command"},
		{"NUL guard", "execute 'x' do\n  not_if \"a\\0hunter2\"\nend", "has a NUL byte in its not_if at line 2"},
		{"NUL cwd", "execute 'x' do\n  cwd \"/a\\0hunter2\"\n  creates '/a'\nend", "gives cwd a path with a NUL byte at line 2"},
		{"NUL creates", "execute 'x' do\n  creates \"/a\\0hunter2\"\nend", "gives creates a path with a NUL byte at line 2"},
		{"NUL environment", "execute 'x' do\n  environment 'A' => \"a\\0hunter2\"\n  creates '/a'\nend", "sets environment at line 2 with a NUL byte in A"},
		{"environment text", "execute 'x' do\n  environment 'A=1'\n  creates '/a'\nend", "sets environment to something other than a hash of variable names and text at line 2"},
		{"environment name", "execute 'x' do\n  environment 'A-B' => '1'\n  creates '/a'\nend", "sets environment to something other than a hash of variable names and text at line 2"},
		{"environment symbol", "execute 'x' do\n  environment A: '1'\n  creates '/a'\nend", "sets environment to something other than a hash of variable names and text at line 2"},
		{"environment node", "execute 'x' do\n  environment 'A' => node['a']\n  creates '/a'\nend", "reads node['a'] at line 2, which no attribute file or recipe of the run sets"},
		{"environment secret name", "execute 'x' do\n  environment 'DB_PASSWORD' => 'hunter2'\n  creates '/a'\nend", "sets environment at line 2 with DB_PASSWORD, a name that looks like a secret's"},
		{"environment secret value", "execute 'x' do\n  environment 'URL' => 'https://u:hunter2@example.com'\n  creates '/a'\nend", "sets environment at line 2 with URL set to a value that looks like a secret"},
		{"returns", "execute 'x' do\n  returns [0, 1]\n  creates '/a'\nend", "sets returns at line 2 to something other than 0"},
		{"guard_interpreter", "execute 'x' do\n  guard_interpreter :powershell_script\n  creates '/a'\nend", "sets guard_interpreter at line 2 to something other than :default or :bash"},
		{"bash execute interpreter", "bash 'x' do\n  code 'true'\n  guard_interpreter :execute\n  creates '/a'\nend", "sets guard_interpreter at line 3 to something other than :default or :bash"},
		{"relative creates", "execute 'x' do\n  creates 'a'\nend", "gives creates something other than an absolute, clean path at line 2"},
		{"backslash creates", "execute 'x' do\n  creates '/a\\\\b'\nend", "gives creates something other than an absolute, clean path at line 2"},
		{"user guard", "execute 'x' do\n  user 'app'\n  not_if 'true'\nend", "runs as app, and Chef runs its not_if at line 3 as that user too, where a command step's unless runs as the login"},
		{"user bash guard", "bash 'x' do\n  code 'true'\n  user 'app'\n  guard_interpreter :bash\n  only_if 'true'\nend", "runs as app, and Chef runs its only_if at line 5 as that user too"},
		{"guard node", "execute 'x' do\n  not_if \"test -e #{node['f']}\"\nend", "reads node['f'] at line 2, which no attribute file or recipe of the run sets"},
		{"guard three", "execute 'x' do\n  not_if 'a', { cwd: '/' }, 'b'\nend", "gives not_if something other than a command in plain text at line 2"},
		{"guard second", "execute 'x' do\n  only_if 'a', 'b'\nend", "gives only_if something other than a command in plain text at line 2"},
		{"empty guard", "execute 'x' do\n  not_if ''\nend", "has an empty not_if command at line 2"},
		{"secret guard", "execute 'x' do\n  only_if 'curl -fs https://u:hunter2@example.com'\nend", "has an only_if at line 2 that looks like it holds a secret"},
		{"guard string option", "execute 'x' do\n  not_if 'true', 'cwd' => '/'\nend", "gives not_if an option at line 2 that isn't a symbol"},
		{"guard user", "execute 'x' do\n  not_if 'true', user: 'app'\nend", "runs its not_if at line 2 as another user, where the step's guard runs as the login"},
		{"guard cwd", "execute 'x' do\n  not_if 'true', cwd: 'tmp'\nend", "gives not_if's cwd something other than an absolute, clean path at line 2"},
		{"guard environment", "execute 'x' do\n  not_if 'true', environment: 'A=1'\nend", "gives its not_if an environment to something other than a hash"},
		{"guard environment secret", "execute 'x' do\n  not_if 'true', environment: { 'TOKEN' => 'hunter2' }\nend", "gives its not_if an environment at line 2 with TOKEN, a name that looks like a secret's"},
		{"guard option", "execute 'x' do\n  not_if 'true', timeout: 5\nend", "gives not_if the option timeout at line 2, which the converter doesn't convert"},
		{"guard without environment", "execute 'x' do\n  environment 'G' => '1'\n  guard_interpreter :default\n  not_if 'true'\nend", "has a not_if at line 4 that Chef runs with an environment other than the resource's"},
		{"bash guard without environment", "bash 'x' do\n  code 'true'\n  environment 'G' => '1'\n  not_if 'true'\nend", "has a not_if at line 4 that Chef runs with an environment other than the resource's"},
		{"guard other environment", "execute 'x' do\n  environment 'G' => '1'\n  only_if 'true', environment: { 'H' => '2' }\nend", "has an only_if at line 3 that Chef runs with an environment other than the resource's"},
		{"guard environment alone", "execute 'x' do\n  only_if 'true', environment: { 'H' => '2' }\nend", "has an only_if at line 2 that Chef runs with an environment other than the resource's"},
		{"group", "execute 'x' do\n  group 'adm'\n  creates '/a'\nend", "sets group at line 2, which the converter doesn't convert yet"},
		{"umask", "execute 'x' do\n  umask '022'\n  creates '/a'\nend", "sets umask at line 2, which the converter doesn't convert yet"},
		{"live_stream", "execute 'x' do\n  live_stream true\n  creates '/a'\nend", "sets live_stream at line 2, which the converter doesn't convert yet"},
		{"timeout", "execute 'x' do\n  timeout 3600\n  creates '/a'\nend", "sets timeout at line 2, which the converter doesn't convert yet"},
		{"sensitive", "execute 'x' do\n  sensitive true\n  creates '/a'\nend", "sets sensitive at line 2, which the converter doesn't convert yet"},
		{"flags", "bash 'x' do\n  code 'true'\n  flags '-e'\n  creates '/a'\nend", "sets flags at line 3, which the converter doesn't convert yet"},
		{"interpreter", "bash 'x' do\n  code 'true'\n  interpreter 'zsh'\n  creates '/a'\nend", "sets interpreter at line 3, which the converter doesn't convert yet"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe + "\npackage 'tree'\n"})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) != 1 || res.Review[0].Line != 1 || !strings.HasPrefix(res.Review[0].Reason, c.want) || res.Converted != 1 {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
			if strings.Contains(fmt.Sprint(res.Review), "hunter2") || strings.Contains(string(res.HCL), "hunter2") {
				t.Errorf("the secret is shown: %+v\n%s", res.Review, res.HCL)
			}
		})
	}
}

// A signed URL in an execute or bash command, or a .netrc line in a
// cookbook_file, stays for review, with nothing the converter prints
// holding the secret, S3NT1NEL or Q7zK, a value too short for
// secretDirective (#2555). The plain forms convert.
func TestCommandURLAndNetrcSecrets(t *testing.T) {
	for name, c := range map[string]struct {
		files  map[string]string
		review bool
	}{
		"execute title":         {map[string]string{"recipes/default.rb": "execute 'curl -fsSL https://h.example/a?sig=S3NT1NEL1 -o /tmp/a' do\n  creates '/tmp/a'\nend\n"}, true},
		"execute command":       {map[string]string{"recipes/default.rb": "execute 'fetch' do\n  command \"curl -fsSL 'https://b.s3.amazonaws.com/a?X-Amz-Signature=S3NT1NEL2' -o /tmp/a\"\n  creates '/tmp/a'\nend\n"}, true},
		"title only":            {map[string]string{"recipes/default.rb": "execute 'get https://h.example/a?sig=S3NT1NEL7' do\n  command 'true'\n  creates '/tmp/a'\nend\n"}, true},
		"reviewed title":        {map[string]string{"recipes/default.rb": "package 'https://h.example/a.rpm?sig=S3NT1NEL8' do\n  action :reconfig\nend\n"}, true},
		"package title":         {map[string]string{"recipes/default.rb": "package 'https://h.example/b.rpm?sig=S3NT1NEL9'\n"}, true},
		"bash code":             {map[string]string{"recipes/default.rb": "bash 'fetch' do\n  code 'wget -q -O /tmp/a https://h.example/a#access_token=S3NT1NEL3'\n  creates '/tmp/a'\nend\n"}, true},
		"amz second param":      {map[string]string{"recipes/default.rb": "execute 'get' do\n  command 'curl -o /b https://h.example/a?X-Amz-Algorithm=AWS4&X-Amz-Signature=S3NT1NELb'\n  creates '/b'\nend\n"}, true},
		"quoted semicolon":      {map[string]string{"recipes/default.rb": "execute 'get' do\n  command 'curl -o /b \"https://h.example/a?x=1;sig=S3NT1NELc\"'\n  creates '/b'\nend\n"}, true},
		"bash heredoc":          {map[string]string{"recipes/default.rb": "bash 'get' do\n  code <<-EOH\n    cd /tmp && curl -o /b 'https://h.example/a?v=1&sig=S3NT1NELd'\n  EOH\n  creates '/b'\nend\n"}, true},
		"guard":                 {map[string]string{"recipes/default.rb": "execute 'true' do\n  not_if 'curl -f \"https://h.example/a?v=1&sig=S3NT1NELe\"'\nend\n"}, true},
		"netrc prose 1":         {map[string]string{"recipes/default.rb": "cookbook_file '/etc/motd'\n", "files/default/motd": "# Disable root login with password authentication\n"}, false},
		"netrc prose 2":         {map[string]string{"recipes/default.rb": "cookbook_file '/etc/motd'\n", "files/default/motd": "After login change password immediately\n"}, false},
		"netrc prose 3":         {map[string]string{"recipes/default.rb": "cookbook_file '/etc/motd'\n", "files/default/motd": "login failed password incorrect\n"}, false},
		"netrc prose 4":         {map[string]string{"recipes/default.rb": "cookbook_file '/etc/motd'\n", "files/default/motd": "the machine learning password manager\n"}, false},
		"execute netrc":         {map[string]string{"recipes/default.rb": "execute 'echo \"machine h login bob password S3NT1NEL4\" > /root/.netrc' do\n  creates '/root/.netrc'\nend\n"}, true},
		"cookbook_file netrc":   {map[string]string{"recipes/default.rb": "cookbook_file '/root/.netrc'\n", "files/default/.netrc": "machine h.example login bob password S3NT1NEL5\n"}, true},
		"cookbook_file default": {map[string]string{"recipes/default.rb": "cookbook_file '/root/.netrc'\n", "files/default/.netrc": "default login x password S3NT1NEL6\n"}, true},
		"netrc two lines":       {map[string]string{"recipes/default.rb": "cookbook_file '/root/.netrc'\n", "files/default/.netrc": "machine h.example\n  login bob password S3NT1NELf\n"}, true},
		"netrc crlf":            {map[string]string{"recipes/default.rb": "cookbook_file '/root/.netrc'\n", "files/default/.netrc": "machine h.example\r\nlogin bob password S3NT1NELg\r\n"}, true},
		"netrc three lines":     {map[string]string{"recipes/default.rb": "cookbook_file '/root/.netrc'\n", "files/default/.netrc": "machine h.example\nlogin bob\npassword Q7zK\n"}, true},
		"netrc second machine":  {map[string]string{"recipes/default.rb": "cookbook_file '/root/.netrc'\n", "files/default/.netrc": "machine a login u machine b login v password S3NT1NELi\n"}, true},
		"netrc port":            {map[string]string{"recipes/default.rb": "cookbook_file '/root/.netrc'\n", "files/default/.netrc": "machine h.example port 21 login bob password S3NT1NELj\n"}, true},
		"netrc prose 5":         {map[string]string{"recipes/default.rb": "cookbook_file '/etc/motd'\n", "files/default/motd": "login bob password x\nmachine h\n"}, false},
		"curl plain":            {map[string]string{"recipes/default.rb": "execute 'curl -fsSL https://example.com/file.tgz -o /tmp/file.tgz' do\n  creates '/tmp/file.tgz'\nend\n"}, false},
		"password prose":        {map[string]string{"recipes/default.rb": "cookbook_file '/etc/motd'\n", "files/default/motd": "The password is required. Login as root, then the password prompt shows.\n"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := cookbook(t, c.files)
			if err != nil {
				t.Fatal(err)
			}
			if c.review != (len(res.Review) == 1 && res.Converted == 0) || !c.review && (len(res.Review) != 0 || res.Converted != 1) {
				t.Fatalf("converted %d, review %+v, want review %v", res.Converted, res.Review, c.review)
			}
			if out := printed(res); strings.Contains(out, "S3NT1NEL") || strings.Contains(out, "Q7zK") {
				t.Errorf("the secret is shown:\n%s", out)
			}
		})
	}
}
