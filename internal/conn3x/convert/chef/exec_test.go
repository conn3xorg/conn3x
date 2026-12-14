// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"fmt"
	"strings"
	"testing"
)

// execute and bash, as the command steps they write, every value in them
// escaped for HCL.
func TestCommands(t *testing.T) {
	for _, c := range []struct{ name, recipe, want string }{
		{"name is the command", "execute 'make install' do\n  creates '/usr/local/bin/app'\nend", `step "make_install_execute" {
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
		{"numeric user", "execute 'id' do\n  user 1000\n  creates '/x'\nend", `user    = "1000"`},
		{"escaped", "execute 'esc' do\n  command \"echo ${HOME} %{x} \\\"q\\\"\\nnext\"\n  cwd '/srv/${a}%{b}'\n  environment 'A' => '${x}%{y}\"'\n  only_if 'test \"${HOME}\" != \"%{x}\"'\nend", `command = "cd '/srv/$${a}%%{b}' || exit; echo $${HOME} %%{x} \"q\"\nnext"
      unless  = "cd / || exit; ! ( cd '/srv/$${a}%%{b}' || exit; test \"$${HOME}\" != \"%%{x}\" )"
      environment = {
        A = "$${x}%%{y}\""
      }`},
		{"bash heredoc", "bash 'script' do\n  code <<-EOH\n    set -u\n    echo \"it's ${HOME}\"\n  EOH\n  only_if 'true'\nend", `command = "cd / || exit; bash -c '    set -u\n    echo \"it'\\''s $${HOME}\"\n'"`},
		{"guard cwd", "execute 'x' do\n  not_if 'test -e x', cwd: '/srv/a b'\nend", `unless  = "cd / || exit; ( cd '/srv/a b' || exit; test -e x )"`},
		{"guard_interpreter bash", "bash 'x' do\n  code 'true'\n  cwd '/srv'\n  guard_interpreter :bash\n  not_if 'test -e y'\nend", `unless  = "cd / || exit; ( cd /srv || exit; bash -c 'test -e y' )"`},
		{"guard_interpreter execute", "execute 'x' do\n  guard_interpreter :execute\n  not_if 'true'\nend", `unless  = "cd / || exit; ( true )"`},
		// With :default, the guards run as root, as the unless does.
		{"default interpreter user", "execute 'x' do\n  user 'app'\n  guard_interpreter :default\n  not_if 'true'\nend", `user    = "app"`},
		{"bash user", "bash 'x' do\n  code 'true'\n  user 'app'\n  only_if 'true'\nend", `user    = "app"`},
		{"same environment", "execute 'x' do\n  environment 'G' => '1'\n  guard_interpreter :default\n  not_if 'test \"$G\" = 1', environment: { 'G' => '1' }\nend", `unless  = "cd / || exit; ( test \"$G\" = 1 )"`},
		{"replaced environment", "execute 'x' do\n  environment 'G' => '1'\n  not_if 'true', environment: { 'G' => '1' }\nend", `unless  = "cd / || exit; ( true )"`},
		{"creates and guards", "execute 'x' do\n  creates '/a'\n  not_if 'false'\n  only_if 'true'\n  only_if 'true'\nend", `unless  = "cd / || exit; ( [ -e /a ] ) || ( false ) || ! ( ( true ) && ( true ) )"`},
		{"nothing", "execute 'x' do\n  command 'make'\n  timeout 10\n  action :nothing\nend", "execute[x], does nothing unless notified"},
		{"no actions", "bash 'x' do\n  action []\nend", "bash[x], does nothing unless notified"},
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

// Each value of an execute or bash the converter doesn't convert leaves
// that resource for review, never quoting a command, guard or value that
// could hold a secret.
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
		{"code node", "bash 'x' do\n  code node['x']\n  creates '/a'\nend", "gives code something other than plain text at line 2"},
		{"empty command", "execute 'x' do\n  command ' '\n  creates '/a'\nend", "has an empty command"},
		{"secret command", "execute 'x' do\n  command 'curl -u deploy:hunter2 https://deploy:hunter2@example.com'\n  creates '/a'\nend", "has a command that looks like it holds a secret"},
		{"secret code", "bash 'x' do\n  code \"git clone https://deploy:hunter2@example.com/r\\n\"\n  creates '/a'\nend", "has a command that looks like it holds a secret"},
		{"relative cwd", "execute 'x' do\n  cwd 'srv'\n  creates '/a'\nend", "gives cwd something other than an absolute, clean path at line 2"},
		{"backslash cwd", "execute 'x' do\n  cwd '/srv\\\\a'\n  creates '/a'\nend", "gives cwd something other than an absolute, clean path at line 2"},
		{"unclean cwd", "execute 'x' do\n  cwd '/srv/../etc'\n  creates '/a'\nend", "gives cwd something other than an absolute, clean path at line 2"},
		{"secret cwd", "execute 'x' do\n  cwd '/srv/ghp_" + strings.Repeat("a", 36) + "hunter2'\n  creates '/a'\nend", "gives cwd a path at line 2 that looks like it holds a secret"},
		{"secret creates", "execute 'x' do\n  creates '/srv/ghp_" + strings.Repeat("a", 36) + "hunter2'\nend", "gives creates a path at line 2 that looks like it holds a secret"},
		{"bad user", "execute 'x' do\n  user 'a b'\n  creates '/a'\nend", "gives user something other than a user's name or uid at line 2"},
		{"environment text", "execute 'x' do\n  environment 'A=1'\n  creates '/a'\nend", "sets environment to something other than a hash of variable names and text at line 2"},
		{"environment name", "execute 'x' do\n  environment 'A-B' => '1'\n  creates '/a'\nend", "sets environment to something other than a hash of variable names and text at line 2"},
		{"environment symbol", "execute 'x' do\n  environment A: '1'\n  creates '/a'\nend", "sets environment to something other than a hash of variable names and text at line 2"},
		{"environment node", "execute 'x' do\n  environment 'A' => node['a']\n  creates '/a'\nend", "sets environment to something other than a hash of variable names and text at line 2"},
		{"environment secret name", "execute 'x' do\n  environment 'DB_PASSWORD' => 'hunter2'\n  creates '/a'\nend", "sets environment at line 2 with DB_PASSWORD, a name that looks like a secret's"},
		{"environment secret value", "execute 'x' do\n  environment 'URL' => 'https://u:hunter2@example.com'\n  creates '/a'\nend", "sets environment at line 2 with URL set to a value that looks like a secret"},
		{"returns", "execute 'x' do\n  returns [0, 1]\n  creates '/a'\nend", "sets returns at line 2 to something other than 0"},
		{"guard_interpreter", "execute 'x' do\n  guard_interpreter :powershell_script\n  creates '/a'\nend", "sets guard_interpreter at line 2 to something other than :default or :bash"},
		{"bash execute interpreter", "bash 'x' do\n  code 'true'\n  guard_interpreter :execute\n  creates '/a'\nend", "sets guard_interpreter at line 3 to something other than :default or :bash"},
		{"relative creates", "execute 'x' do\n  creates 'a'\nend", "gives creates something other than an absolute, clean path at line 2"},
		{"backslash creates", "execute 'x' do\n  creates '/a\\\\b'\nend", "gives creates something other than an absolute, clean path at line 2"},
		{"user guard", "execute 'x' do\n  user 'app'\n  not_if 'true'\nend", "runs as app, and Chef runs its not_if at line 3 as that user too, where a command step's unless runs as the login"},
		{"user bash guard", "bash 'x' do\n  code 'true'\n  user 'app'\n  guard_interpreter :bash\n  only_if 'true'\nend", "runs as app, and Chef runs its only_if at line 5 as that user too"},
		{"guard node", "execute 'x' do\n  not_if \"test -e #{node['f']}\"\nend", "gives not_if something other than a command in plain text at line 2"},
		{"guard three", "execute 'x' do\n  not_if 'a', { cwd: '/' }, 'b'\nend", "gives not_if something other than a command in plain text at line 2"},
		{"guard second", "execute 'x' do\n  only_if 'a', 'b'\nend", "gives only_if something other than a command in plain text at line 2"},
		{"empty guard", "execute 'x' do\n  not_if ''\nend", "has an empty not_if command at line 2"},
		{"secret guard", "execute 'x' do\n  only_if 'curl -fs https://u:hunter2@example.com'\nend", "has an only_if at line 2 that looks like it holds a secret"},
		{"guard comment", "execute 'x' do\n  not_if 'true # comment'\nend", "has a not_if command at line 2 with more than one line or a #"},
		{"guard lines", "execute 'x' do\n  not_if \"true\\nfalse\"\nend", "has a not_if command at line 2 with more than one line or a #"},
		{"guard broken", "execute 'x' do\n  not_if \"echo 'a\"\nend", "has a not_if command at line 2 that isn't whole shell text"},
		{"guard string option", "execute 'x' do\n  not_if 'true', 'cwd' => '/'\nend", "gives not_if an option at line 2 that isn't a symbol"},
		{"guard user", "execute 'x' do\n  not_if 'true', user: 'app'\nend", "runs its not_if at line 2 as another user, and a command step's unless runs as the login"},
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
