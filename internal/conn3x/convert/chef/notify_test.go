// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// cincRun is one run in notify.cinc.json.
type cincRun struct {
	OK        bool     `json:"ok"`
	Log       []string `json:"log"`
	Updated   []int    `json:"updated"`
	Systemctl []string `json:"systemctl"`
}

// notifyRuns are the runs of notify.cinc.json but the default recipe's
// applies, which TestConvertChefNotify reads.
func notifyRuns(t *testing.T) map[string]cincRun {
	t.Helper()
	var raw map[string]json.RawMessage
	readRecord(t, "notify.cinc.json", &raw)
	out := map[string]cincRun{}
	for k, v := range raw {
		if k == "notify::default" {
			continue
		}
		var r cincRun
		if err := json.Unmarshal(v, &r); err != nil {
			t.Fatal(err)
		}
		out[k] = r
	}
	return out
}

var (
	stepLine = regexp.MustCompile(`(?m)^  # Chef: \S+ line (\d+), .*\n(?:  # .*\n)*  step "([^"]+)"`)
	echoed   = regexp.MustCompile(`echo (\S+) >>`)
)

// simulate applies the circuit in res as Conn3x runs handlers, with the
// steps of the resources at the lines in changed changing the host, and
// returns what the commands it ran logged. A command ending in false
// fails, and stops the apply there, before any handler at the end.
func simulate(t *testing.T, res convert.Result, changed []int) []string {
	t.Helper()
	lines := map[string]int{}
	for _, m := range stepLine.FindAllStringSubmatch(string(res.HCL), -1) {
		lines[m[2]], _ = strconv.Atoi(m[1])
	}
	f, diags := hclsyntax.ParseConfig(res.HCL, "main.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	str := func(b *hclsyntax.Block, k string) string {
		v, diags := b.Body.Attributes[k].Expr.Value(nil)
		if diags.HasErrors() {
			t.Fatal(diags)
		}
		return v.AsString()
	}
	var log []string
	var order []string
	handlers := map[string]*hclsyntax.Block{}
	var pending []string
	// run runs the pending handlers, and is whether one failed, which
	// stops the ones after it and the apply.
	run := func() bool {
		for _, h := range order {
			if slices.Contains(pending, h) {
				b := handlers[h]
				if b.Type != "command" {
					t.Fatalf("handler %s isn't a command", h)
				}
				cmd := str(b, "command")
				if strings.HasSuffix(cmd, "; false") {
					return true
				}
				log = append(log, echoed.FindStringSubmatch(cmd)[1])
			}
		}
		pending = nil
		return false
	}
	top := f.Body.(*hclsyntax.Body).Blocks
	body := top[len(top)-1].Body
	for _, b := range body.Blocks {
		if b.Type == "handler" {
			order = append(order, b.Labels[0])
			handlers[b.Labels[0]] = b.Body.Blocks[0]
		}
	}
	for _, b := range body.Blocks {
		switch b.Type {
		case "step":
			inner := b.Body.Blocks[0]
			fails := inner.Type == "command" && strings.HasSuffix(str(inner, "command"), "; false")
			if !slices.Contains(changed, lines[b.Labels[0]]) && !fails {
				continue
			}
			if fails {
				return log
			}
			if inner.Type == "command" {
				log = append(log, echoed.FindStringSubmatch(str(inner, "command"))[1])
			}
			if a := b.Body.Attributes["notify"]; a != nil {
				exprs, diags := hcl.ExprList(a.Expr)
				if diags.HasErrors() {
					t.Fatal(diags)
				}
				for _, e := range exprs {
					tr, diags := hcl.AbsTraversalForExpr(e)
					if diags.HasErrors() {
						t.Fatal(diags)
					}
					if h := tr[1].(hcl.TraverseAttr).Name; !slices.Contains(pending, h) {
						pending = append(pending, h)
					}
				}
			}
		case "flush":
			if run() {
				return log
			}
		}
	}
	run()
	return log
}

// TestNotifyMatchesCinc holds the converted circuit of each queue recipe
// of the notify cookbook to what Cinc ran: applied with the steps of the
// resources that changed under Cinc changing, its handlers log what
// Cinc's notifications did, in the same order, or the converter wrote
// the note that says how they differ, and the circuit does what that
// note says.
func TestNotifyMatchesCinc(t *testing.T) {
	runs := notifyRuns(t)
	for _, c := range []struct {
		recipe string
		// want is what the circuit logs where it differs from Cinc, with
		// the note on task that says so.
		want       []string
		task, note string
	}{
		{recipe: "dedup"},
		{"order", []string{"log-a", "log-b"}, "execute[…]", "the resources that notify this handler and handler.execute_line_8 queue them in turn, so Chef can run that one first"},
		{"fail", nil, "execute[…]", failedRun},
		// The failed handler stops the one after it, which Chef runs.
		{"failing", nil, "execute[…]", failedRun},
		{recipe: "immediate"},
		{"twice", []string{"log-b", "log-b", "log-a"}, "file[/srv/c3x-notify/two]", "Chef runs handler.execute_line_3 and handler.execute_line_8 right after this resource changes, in that order, and the handlers are written in another, which a flush would run them in; the circuit runs them at the next flush, or once every step is done. If other resources also notify them immediately and change before that flush, the circuit runs them once there, where Chef runs them once for each of those resources."},
		{"queued", []string{"mark", "log-a"}, "file[/srv/c3x-notify/two]", "Chef runs handler.execute_line_4 right after this resource changes; a flush here would also run it for a delayed notification Chef runs at the end of the run, so the circuit runs it at the next flush, or once every step is done. If other resources also notify it immediately and change before that flush, the circuit runs it once there, where Chef runs it once for each of those resources."},
		{recipe: "subscribes"},
	} {
		t.Run(c.recipe, func(t *testing.T) {
			cinc, ok := runs["notify::"+c.recipe]
			if !ok || cinc.Updated == nil {
				t.Fatalf("notify.cinc.json has no run of notify::%s", c.recipe)
			}
			res, err := Convert(filepath.Join(cookbooks, "notify"), "notify::"+c.recipe, []string{cookbooks})
			if err != nil {
				t.Fatal(err)
			}
			// log-d subscribes to a resource the run doesn't have, which
			// Chef ignores and the converter doesn't guess at.
			if c.recipe == "subscribes" {
				if len(res.Review) != 1 || res.Review[0].Line != 26 || !strings.Contains(res.Review[0].Reason, "naming a resource that isn't in the run") {
					t.Fatalf("review %v", res.Review)
				}
			} else if len(res.Review) > 0 {
				t.Fatalf("review %v", res.Review)
			}
			got := simulate(t, res, cinc.Updated)
			want := cinc.Log
			if c.note != "" {
				if slices.Equal(c.want, cinc.Log) {
					t.Fatalf("Cinc logged %q, the difference the note is for", cinc.Log)
				}
				if !noted(res, c.task, c.note) {
					t.Errorf("no note on %s saying %q: %v", c.task, c.note, res.Notes)
				}
				want = c.want
			}
			if strings.Join(got, "|") != strings.Join(want, "|") {
				t.Errorf("the circuit logged %q, want %q (Cinc: %q)\n%s", got, want, cinc.Log, res.HCL)
			}
		})
	}
}

// TestServiceHandlersMatchCinc holds the service handlers to what Cinc's
// systemd provider ran: systemctl restart for :restart and systemctl
// reload for :reload, supports or not; nothing for a reload of a stopped
// unit, which try-reload leaves stopped too; and a failed run for a unit
// that can't reload, which the note says.
func TestServiceHandlersMatchCinc(t *testing.T) {
	runs := notifyRuns(t)
	sd, nr := runs["notify::systemd"], runs["notify::noreload"]
	asked := func(r cincRun, verb, unit string) bool {
		return slices.Contains(r.Systemctl, "systemctl --system "+verb+" "+unit)
	}
	switch {
	case !sd.OK || !asked(sd, "restart", "c3x-a") || !asked(sd, "restart", "c3x-b") || !asked(sd, "reload", "c3x-c"):
		t.Fatalf("Cinc didn't restart c3x-a and c3x-b and reload c3x-c: %+v", sd)
	case slices.ContainsFunc(sd.Systemctl, func(s string) bool { return strings.HasSuffix(s, " c3x-d") && !strings.Contains(s, " show ") }):
		t.Fatalf("Cinc acted on c3x-d, which was stopped: %+v", sd)
	case nr.OK || !asked(nr, "reload", "c3x-e"):
		t.Fatalf("Cinc's reload of c3x-e, which can't reload, didn't fail: %+v", nr)
	}
	res, err := Convert(filepath.Join(cookbooks, "notify"), "notify::systemd", []string{cookbooks})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) > 0 {
		t.Fatalf("review %v", res.Review)
	}
	for unit, action := range map[string]string{"c3x-a": "restart", "c3x-b": "restart", "c3x-c": "try-reload", "c3x-d": "try-reload"} {
		verb := strings.TrimPrefix(action, "try-")
		want := "handler \"" + strings.ReplaceAll(unit, "-", "_") + "_" + verb + "\" {\n    service {\n      name   = \"" + unit + "\"\n      action = \"" + action + "\"\n    }\n  }"
		if !strings.Contains(string(res.HCL), want) {
			t.Errorf("no %s handler for %s:\n%s", action, unit, res.HCL)
		}
	}
	if !noted(res, "service[c3x-c]", tryReload) {
		t.Errorf("notes %v", res.Notes)
	}
}

// A notification the converter can't wire leaves the resource whose block
// has it for review, saying why.
func TestNotifyReview(t *testing.T) {
	file := func(notify string) string {
		return "file '/etc/x.conf' do\n  content 'x'\n  " + notify + "\nend\n"
	}
	const nginx = "service 'nginx' do\n  action :nothing\nend\n"
	subscriber := func(sub string) string { return "service 'nginx' do\n  action :nothing\n  " + sub + "\nend\n" }
	for _, c := range []struct {
		name, recipe string
		// want are the resources left for review, as line: reason.
		want []string
	}{
		{"not in the run", file("notifies :restart, 'service[nginx]'"), []string{"1: has notifies at line 3 naming a resource that isn't in the run as the converter read it"}},
		{"space in the name", file("notifies :restart, 'service[ nginx]'") + nginx, []string{"1: has notifies at line 3 naming a resource with a comma, a bracket or a space at an end of its name"}},
		{"space after the name", file("notifies :restart, 'service[nginx ]'") + nginx, []string{"1: has notifies at line 3 naming a resource with a comma"}},
		{"space before the bracket", file("notifies :restart, 'service [nginx]'") + nginx, []string{"1: has notifies at line 3 naming something other than one resource as 'type[name]'"}},
		{"capital type", file("notifies :restart, 'Service[nginx]'") + nginx, []string{"1: has notifies at line 3 naming something other than one resource"}},
		{"no bracket", file("notifies :restart, 'nginx'") + nginx, []string{"1: has notifies at line 3 naming something other than one resource"}},
		{"empty name", file("notifies :restart, 'service[]'") + nginx, []string{"1: has notifies at line 3 naming something other than one resource"}},
		{"two names", file("notifies :restart, 'service[nginx,php]'") + nginx, []string{"1: has notifies at line 3 naming a resource with a comma"}},
		{"nested brackets", file("notifies :restart, 'service[a[b]]'") + nginx, []string{"1: has notifies at line 3 naming a resource with a comma"}},
		{"twice in the run", file("notifies :restart, 'service[nginx]'") + nginx + nginx, []string{"1: has notifies at line 3 naming a resource the run has 2 of, and the converter doesn't guess which one Chef finds"}},
		{"before", file("notifies :restart, 'service[nginx]', :before") + nginx, []string{"1: has notifies at line 3 with :before for other than an execute or bash"}},
		{"unknown timer", file("notifies :restart, 'service[nginx]', :later") + nginx, []string{"1: has notifies at line 3 with a timer Chef doesn't have"}},
		{"string timer", file("notifies :restart, 'service[nginx]', 'delayed'") + nginx, []string{"1: has notifies at line 3 with something other than an action"}},
		{"string action", file("notifies 'restart', 'service[nginx]'") + nginx, []string{"1: has notifies at line 3 with something other than an action"}},
		{"hash target", file("notifies :restart, service: 'nginx'") + nginx, []string{"1: has notifies at line 3 with something other than an action"}},
		{"node read target", file("notifies :restart, \"service[#{node['s']}]\"") + nginx, []string{"1: reads node['s'] at line 3, which no attribute file or recipe of the run sets"}},
		{"array subscribes", subscriber("subscribes :restart, ['file[/a]', 'file[/b]']"), []string{"1: has subscribes at line 3 with something other than an action"}},
		{"start", file("notifies :start, 'service[nginx]'") + nginx, []string{"1: has notifies at line 3, and asks service[nginx] for :start, where a handler only restarts or reloads a service, or runs an execute or bash"}},
		{"package", file("notifies :upgrade, 'package[git]'") + "package 'git'\n", []string{"1: has notifies at line 3, and asks package[git] for :upgrade"}},
		{"execute that runs", file("notifies :run, 'execute[x]'") + "execute 'x' do\n  command 'make'\n  creates '/x'\nend\n", []string{"1: has notifies at line 3, and the execute it notifies runs where it is too, which a command handler can't; give it action :nothing"}},
		{"execute with not_if", file("notifies :run, 'execute[x]'") + "execute 'x' do\n  command 'make'\n  not_if 'test -e /x'\n  action :nothing\nend\n", []string{"1: has notifies at line 3, and the execute it notifies, at line 5, has a not_if at line 7, which Chef checks when notified too, and a command handler has no guards"}},
		{"execute with creates", file("notifies :run, 'execute[x]'") + "execute 'x' do\n  command 'make'\n  creates '/x'\n  action :nothing\nend\n", []string{"1: has notifies at line 3, and the execute it notifies, at line 5, has creates"}},
		{"execute with timeout", file("notifies :run, 'execute[x]'") + "execute 'x' do\n  command 'make'\n  timeout 10\n  action :nothing\nend\n", []string{"1: has notifies at line 3, and the execute it notifies, at line 5, sets timeout at line 7"}},
		{"bash without code", file("notifies :run, 'bash[x]'") + "bash 'x' do\n  action :nothing\nend\n", []string{"1: has notifies at line 3, and the bash it notifies, at line 5, has no code"}},
		{"target left for review", file("notifies :restart, 'service[nginx]'") + "service 'nginx' do\n  action :restart\nend\n", []string{"1: has notifies at line 3 for the resource at a/recipes/default.rb line 5, which is left for review", "5: has action :restart"}},
		{"target with a guard", file("notifies :restart, 'service[nginx]'") + "service 'nginx' do\n  action :nothing\n  only_if 'true'\nend\n", []string{"1: has notifies at line 3 for the resource at a/recipes/default.rb line 5, which is left for review", "5: has a guard, which a handler can't have"}},
		{"bad supports", file("notifies :restart, 'service[nginx]'") + "service 'nginx' do\n  supports status: true\n  action :nothing\nend\n", []string{"1: has notifies at line 3 for the resource", "5: gives supports something other than restart: or reload: true or false at line 6"}},
		{"subscribed to one left for review", "package 'git' do\n  version '1'\nend\n" + subscriber("subscribes :restart, 'package[git]'"), []string{"1: sets version", "4: has subscribes at line 6 for the resource at a/recipes/default.rb line 1, which is left for review"}},
		{"notifier that does nothing", "file '/etc/x.conf' do\n  action :nothing\n  notifies :restart, 'service[nginx]'\nend\n" + nginx, []string{"1: has notifies at line 3, and the resource does nothing unless notified, where a handler can't notify another"}},
		{"subscribed to one that does nothing", "file '/etc/x.conf' do\n  action :nothing\nend\n" + subscriber("subscribes :restart, 'file[/etc/x.conf]'"), []string{"4: has subscribes at line 6 for the resource at a/recipes/default.rb line 1, which does nothing unless notified"}},
		// A resource left for review leaves the ones notifying it for
		// review in turn, and theirs.
		{"chain", file("notifies :restart, 'service[nginx]'") + subscriber("subscribes :restart, 'package[git]'") + "package 'git' do\n  version '1'\nend\n", []string{"1: has notifies at line 3 for the resource at a/recipes/default.rb line 5, which is left for review", "5: has subscribes at line 7 for the resource at a/recipes/default.rb line 9", "9: sets version"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range res.Review {
				got = append(got, fmt.Sprintf("%d: %s", r.Line, r.Reason))
			}
			ok := len(got) == len(c.want)
			for i := 0; ok && i < len(got); i++ {
				ok = strings.HasPrefix(got[i], c.want[i])
			}
			if !ok || strings.Contains(string(res.HCL), "handler \"") || strings.Contains(string(res.HCL), "notify =") {
				t.Errorf("review %q, want %q\n%s", got, c.want, res.HCL)
			}
		})
	}
}

// Neither a reason nor a note quotes what a notification names, nor the
// command a handler runs.
func TestNotifySecretsNotShown(t *testing.T) {
	for _, recipe := range []string{
		"file '/x' do\n  content 'x'\n  notifies :restart, 'service[https://u:hunter2@x]'\nend\n",
		"file '/x' do\n  content 'x'\n  notifies :restart, 'service[https://u:hunter2@x]'\nend\nservice 'https://u:hunter2@x' do\n  action :nothing\nend\n",
		"file '/x' do\n  content 'x'\n  notifies :run, 'execute[mysql -phunter2]'\nend\nexecute 'mysql -phunter2' do\n  action :nothing\nend\n",
		"file '/x' do\n  content 'x'\n  notifies :run, 'execute[x]'\nend\nexecute 'x' do\n  command 'mysql --password=hunter2'\n  action :nothing\nend\n",
	} {
		res, err := cookbook(t, map[string]string{"recipes/default.rb": recipe})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range append(res.Review, res.Notes...) {
			if strings.Contains(r.Task+r.Reason, "hunter2") {
				t.Errorf("%s quotes the secret: %s", r.Task, r.Reason)
			}
		}
		// A command is what the circuit runs; a comment says why.
		for _, l := range strings.Split(string(res.HCL), "\n") {
			if strings.Contains(l, "hunter2") && strings.HasPrefix(strings.TrimSpace(l), "#") {
				t.Errorf("a comment quotes the secret: %s", l)
			}
		}
	}
}

// Each notification that converts as the circuit it writes: the handlers,
// in the order Chef first queues them, what each step notifies, the
// flushes, and the notes where Chef and the circuit differ.
func TestNotifyWiring(t *testing.T) {
	file := func(path string, notify ...string) string {
		s := "file '" + path + "' do\n  content 'x'\n"
		for _, n := range notify {
			s += "  " + n + "\n"
		}
		return s + "end\n"
	}
	svc := func(name string, body ...string) string {
		s := "service '" + name + "' do\n"
		for _, b := range body {
			s += "  " + b + "\n"
		}
		return s + "  action :nothing\nend\n"
	}
	const immediately = "Chef runs the :immediately notifications of the resource above here."
	for _, c := range []struct {
		name, recipe string
		want         []string
		// notes are each note but the ones every handler gets, as
		// task: note.
		notes   []string
		noFlush bool
	}{
		{"service_name and reload", file("/etc/x.conf", "notifies :reload, 'service[web]', :immediately") + "service 'web' do\n  service_name 'nginx'\n  action [:enable, :start]\nend\n",
			[]string{`step "etc_x_conf_file" {
    file {
      path    = "/etc/x.conf"
      content = "x"
    }
    notify = [handler.nginx_reload]
  }

  # ` + immediately + `
  flush "after_etc_x_conf_file" {
  }

  # Chef: a/recipes/default.rb line 5, service[web]
  step "web_service" {
    service {
      name    = "nginx"
      state   = "started"
      enabled = true
    }
  }

  # Chef: a/recipes/default.rb line 5, service[web], when notified to :reload
`, `  handler "nginx_reload" {
    service {
      name   = "nginx"
      action = "try-reload"
    }
  }`},
			[]string{"service[web]: " + tryReload}, false},
		{"a delayed one above", file("/a", "notifies :restart, 'service[x]'") + file("/b", "notifies :restart, 'service[y]', :immediately") + file("/c") + svc("x") + svc("y"),
			[]string{`notify = [handler.x_restart]`, `notify = [handler.y_restart]`, `handler "x_restart"`, `handler "y_restart"`},
			[]string{"file[/b]: Chef runs handler.y_restart right after this resource changes; a flush here would also run handler.x_restart early, so the circuit runs it at the next flush, or once every step is done. If other resources also notify it immediately and change before that flush, the circuit runs it once there, where Chef runs it once for each of those resources."}, true},
		{"delayed and immediately", file("/a", "notifies :restart, 'service[x]', :immediately", "notifies :restart, 'service[x]', :delayed") + file("/b") + svc("x"),
			[]string{`notify = [handler.x_restart]`},
			[]string{"file[/a]: Chef runs handler.x_restart right after this resource changes; a flush here would also run it for a delayed notification Chef runs at the end of the run, so the circuit runs it at the next flush, or once every step is done. If other resources also notify it immediately and change before that flush, the circuit runs it once there, where Chef runs it once for each of those resources."}, true},
		// The end of the circuit, right after the step, is the flush.
		{"immediately at the end", svc("x") + file("/a", "notifies :restart, 'service[x]', :immediately"),
			[]string{`notify = [handler.x_restart]`}, nil, true},
		{"two at once", file("/a", "notifies :restart, 'service[y]', :immediately", "notifies :restart, 'service[x]', :immediately") + file("/b") + svc("x") + svc("y"),
			[]string{`notify = [handler.y_restart, handler.x_restart]`, `flush "after_a_file"`, "handler \"y_restart\" {\n    service {\n      name   = \"y\"\n      action = \"restart\"\n    }\n  }\n\n  # Chef: a/recipes/default.rb line 9, service[x], when notified to :restart"}, nil, false},
		{"interleaved", file("/a", "notifies :restart, 'service[x]'") + file("/b", "notifies :restart, 'service[y]'") + file("/c", "notifies :restart, 'service[x]'") + svc("x") + svc("y"),
			[]string{`handler "x_restart"`},
			[]string{"service[x]: Chef runs delayed notifications in the order resources that changed first queued them, and the resources that notify this handler and handler.y_restart queue them in turn, so Chef can run that one first; handlers run in the order written."}, true},
		{"notifies and subscribes", file("/a", "notifies :restart, 'service[x]'") + svc("x", "subscribes :restart, 'file[/a]'"),
			[]string{"notify = [handler.x_restart]\n"}, nil, true},
		{"subscribes from above", svc("x", "subscribes :restart, 'file[/a]'") + file("/a", "notifies :restart, 'service[y]'") + svc("y"),
			[]string{"notify = [handler.x_restart, handler.y_restart]"}, nil, true},
		{"a step and a handler", file("/a", "notifies :restart, 'service[x]'") + "service 'x' do\n  action :start\nend\n",
			[]string{`step "x_service"`, `handler "x_restart"`}, nil, true},
		{"supports", file("/a", "notifies :restart, 'service[x]'") + "service 'x' do\n  supports restart: false, reload: true\n  action :start\nend\n",
			[]string{`step "x_service"`, `handler "x_restart"`}, nil, true},
		{"escaped", file("/a", "notifies :restart, 'service[a${b}%{c}]'") + svc("a${b}%{c}"),
			[]string{`name   = "a$${b}%%{c}"`}, nil, true},
		{"command handler", file("/a", "notifies :run, 'bash[reexport]'") + "bash 'reexport' do\n  code 'exportfs -ra'\n  cwd '/etc'\n  user 'nfs'\n  environment('LANG' => 'C')\n  action :nothing\nend\n",
			[]string{"handler \"bash_line_5\" {\n    command {\n      command = \"cd /etc || exit; bash -c 'exportfs -ra'\"\n      user    = \"nfs\"\n      environment = {\n        LANG = \"C\"\n      }\n    }\n  }"},
			[]string{"bash[…]: Chef runs the command as this user", "bash[…]: Chef stops the command after 3600 seconds"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": c.recipe})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) > 0 {
				t.Fatalf("review %v", res.Review)
			}
			for _, w := range c.want {
				if !strings.Contains(string(res.HCL), w) {
					t.Errorf("no %q in:\n%s", w, res.HCL)
				}
			}
			if c.noFlush == strings.Contains(string(res.HCL), "flush \"") {
				t.Errorf("flush %v:\n%s", !c.noFlush, res.HCL)
			}
			var got []string
			for _, n := range res.Notes {
				if n.Reason != firstHandler && n.Reason != failedRun && !strings.HasPrefix(n.Reason, "Set mode") {
					got = append(got, n.Task+": "+n.Reason)
				}
			}
			ok := len(got) == len(c.notes)
			for i := 0; ok && i < len(got); i++ {
				ok = strings.HasPrefix(got[i], c.notes[i])
			}
			if !ok {
				t.Errorf("notes %q, want %q", got, c.notes)
			}
		})
	}
}

// A resource whose :immediately notifications Chef runs in another order
// than the handlers are written gets no flush, which would run them in
// the written order, but a note: here Chef builds, then restarts.
func TestNotifyImmediateOrder(t *testing.T) {
	res, err := cookbook(t, map[string]string{"recipes/default.rb": `execute 'build' do
  command 'make'
  action :nothing
end
service 'app' do
  action :nothing
end
file '/a.conf' do
  content 'a'
  notifies :restart, 'service[app]', :immediately
end
file '/b.conf' do
  content 'b'
  notifies :run, 'execute[build]', :immediately
  notifies :restart, 'service[app]', :immediately
end
file '/c.conf' do
  content 'c'
end
`})
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.HCL)
	if len(res.Review) > 0 || !strings.Contains(hcl, `flush "after_a_conf_file"`) || strings.Contains(hcl, `flush "after_b_conf_file"`) ||
		strings.Index(hcl, `handler "app_restart"`) > strings.Index(hcl, `handler "execute_line_1"`) {
		t.Fatalf("review %v\n%s", res.Review, hcl)
	}
	if !noted(res, "file[/b.conf]", "Chef runs handler.execute_line_1 and handler.app_restart right after this resource changes, in that order") {
		t.Errorf("notes %v", res.Notes)
	}
}

// Every handler gets the first-apply note, and the failed-run one unless
// it runs only at flushes, where Chef runs it too, before anything below
// can fail.
func TestNotifyFailedRunNote(t *testing.T) {
	res, err := cookbook(t, map[string]string{"recipes/default.rb": "file '/a' do\n  content 'x'\n  notifies :restart, 'service[x]', :immediately\nend\nfile '/b' do\n  content 'x'\n  notifies :restart, 'service[y]'\nend\nservice 'x' do\n  action :nothing\nend\nservice 'y' do\n  action :nothing\nend\n"})
	if err != nil {
		t.Fatal(err)
	}
	if !noted(res, "service[x]", firstHandler) || noted(res, "service[x]", failedRun) || !noted(res, "service[y]", firstHandler) || !noted(res, "service[y]", failedRun) {
		t.Errorf("notes %v", res.Notes)
	}
}
