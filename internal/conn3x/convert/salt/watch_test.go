// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// Salt applied watch.written seven times, changing the host before each,
// and salt.gen.py recorded what its logging services did and which states
// changed, into watch.salt.json. Played through the converted circuit, a
// step changing where Salt's state did, a handler acts where the circuit
// runs it: at its flush or at the end, in the order written; a command
// with triggers runs when a step in them changed, one with guards where
// Salt ran it. That gives Salt's log, but for the one restart or reload
// the note on a watching service owns up to: Salt skips it when the
// watching state itself changed. The e2e test TestConvertSaltWatch runs
// the circuit itself.
func TestWatchMatchesSalt(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "watch.salt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var applies []struct {
		Name   string
		Log    []string
		States [][4]any
	}
	if err := json.Unmarshal(b, &applies); err != nil {
		t.Fatal(err)
	}
	if len(applies) != 7 {
		t.Fatalf("%d applies recorded, want 7", len(applies))
	}
	res, err := Convert(fixtures, "watch.written")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) > 0 {
		t.Fatalf("review %v", res.Review)
	}
	f, diags := hclsyntax.ParseConfig(res.HCL, "watch.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	type item struct {
		kind, label, block, name, action string
		notify, triggers                 []string
		guarded                          bool
	}
	var items []item
	var written []string // the handlers, in the order written
	handlers := map[string]item{}
	words := func(a *hclsyntax.Attribute) []string {
		var out []string
		if a == nil {
			return nil
		}
		for _, tr := range a.Expr.Variables() {
			out = append(out, strings.TrimPrefix(tr.RootName()+"."+tr[1].(hcl.TraverseAttr).Name, "handler."))
		}
		return out
	}
	str := func(b *hclsyntax.Block, k string) string {
		if a := b.Body.Attributes[k]; a != nil {
			v, _ := a.Expr.Value(nil)
			return v.AsString()
		}
		return ""
	}
	for _, c := range f.Body.(*hclsyntax.Body).Blocks {
		for _, st := range c.Body.Blocks {
			if st.Type == "ssh" {
				continue
			}
			it := item{kind: st.Type, label: st.Labels[0]}
			if len(st.Body.Blocks) > 0 {
				m := st.Body.Blocks[0]
				it.block, it.name, it.action = m.Type, str(m, "name")+str(m, "command"), str(m, "action")
				it.guarded = m.Body.Attributes["unless"] != nil || m.Body.Attributes["creates"] != nil
				for _, v := range words(m.Body.Attributes["triggers"]) {
					// conn3x_file.watch_written__a_conf: the step's label.
					it.triggers = append(it.triggers, v[strings.Index(v, "__")+2:])
				}
			}
			it.notify = words(st.Body.Attributes["notify"])
			if st.Type == "handler" {
				handlers[it.label] = it
				written = append(written, it.label)
			} else {
				items = append(items, it)
			}
		}
	}
	listeners := map[string]bool{}
	for _, a := range applies {
		for _, s := range a.States {
			if id, ok := strings.CutPrefix(s[0].(string), "listener_"); ok {
				listeners[convert.Slug(id)] = true
			}
		}
	}
	if len(handlers) != 3 || len(listeners) != 1 {
		t.Fatalf("%d handlers and %d listeners, want 3 and 1:\n%s", len(handlers), len(listeners), res.HCL)
	}
	echo := regexp.MustCompile(`echo (\w+) >>`)
	extras, skipped := 0, map[string]bool{}
	for _, a := range applies {
		changed := map[string]bool{}
		var order []string
		for _, s := range a.States {
			id := convert.Slug(s[0].(string))
			if !strings.HasPrefix(id, "listener_") {
				order = append(order, id)
			}
			// What the state itself changed: Salt calls mod_watch only when
			// that's nothing, and records what mod_watch changed instead.
			changed[id] = s[2].(bool) && !s[3].(bool)
		}
		var steps, log []string
		var pending []string
		act := func(h string) {
			hd := handlers[h]
			if !listeners[h] && changed[h] {
				extras++ // Salt skips mod_watch here; the note says so
				skipped[h] = true
				return
			}
			if hd.action == "reload" {
				log = append(log, hd.name+" reload")
			} else {
				log = append(log, hd.name+" stop", hd.name+" start")
			}
		}
		for _, it := range items {
			switch it.kind {
			case "flush":
				for _, h := range written {
					if slices.Contains(pending, h) {
						act(h)
					}
				}
				pending = nil
				continue
			case "step":
				steps = append(steps, it.label)
			}
			runs := changed[it.label]
			if it.triggers != nil {
				if it.guarded {
					t.Fatalf("%s has both triggers and guards", it.label)
				}
				runs = slices.ContainsFunc(it.triggers, func(s string) bool { return changed[s] })
			}
			switch {
			case !runs:
			case it.block == "service":
				log = append(log, it.name+" start")
			case it.block == "command":
				log = append(log, echo.FindStringSubmatch(it.name)[1])
			}
			if changed[it.label] {
				for _, h := range it.notify {
					if !slices.Contains(pending, h) {
						pending = append(pending, h)
					}
				}
			}
		}
		for _, h := range written {
			if slices.Contains(pending, h) {
				act(h)
			}
		}
		if !slices.Equal(steps, order) {
			t.Errorf("%s: steps %q, Salt ran %q", a.Name, steps, order)
		}
		if strings.Join(log, "|") != strings.Join(a.Log, "|") {
			t.Errorf("%s: the circuit logs %q, Salt %q", a.Name, log, a.Log)
		}
	}
	// first starts c3x-a and c3x-b, stopped starts c3x-a.
	if extras != 3 {
		t.Errorf("%d restarts or reloads Salt skipped, want 3", extras)
	}
	noted := map[string]bool{}
	for _, n := range res.Notes {
		if n.Reason == extraRestart {
			noted[convert.Slug(strings.Fields(n.Task)[0])] = true
		}
	}
	if !maps.Equal(noted, skipped) {
		t.Errorf("the note on the extra restart is on %v, and Salt skipped mod_watch on %v", noted, skipped)
	}
}

// The other forms: watch that only orders, watch_in, onchanges_in and
// onchanges_any, listen by a bare ID, cwd and env, and two watchers whose
// handlers wait for the end.
func TestWatchForms(t *testing.T) {
	res, err := Convert(fixtures, "watch.forms")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) > 0 {
		t.Fatalf("review %v", res.Review)
	}
	hcl := string(res.HCL)
	for _, want := range []string{
		"  step \"x_conf\" {\n    file {\n      path    = \"/etc/x.conf\"\n      content = \"x\\n\"\n    }\n    notify = [handler.svc_x, handler.svc_z]\n  }",
		"  step \"tool\" {\n    package {\n      name = \"tool\"\n    }\n    notify = [handler.svc_y]\n  }",
		"run the handler of svc-z and svc-y early.\n  step \"svc_x\" {",
		"run the handler of svc-x and svc-z early.\n  step \"svc_y\" {",
		"  step \"stopped\" {\n    service {\n      name  = \"old\"\n      state = \"stopped\"\n    }\n  }",
		"  step \"init\" {\n    command {\n      command = \"cd /root || exit; /usr/local/bin/init\"\n      creates = \"/var/lib/init.done\"\n    }\n  }",
		"      command = \"cd /srv/app || exit; /usr/local/bin/notify \\\"$LEVEL\\\"\"\n      environment = {\n        LEVEL = \"info\"\n      }\n      triggers = [conn3x_file.watch_forms__z_conf[each.key].revision, conn3x_file.watch_forms__x_conf[each.key].revision, conn3x_package.watch_forms__tool[each.key].revision]",
		"  handler \"svc_y\" {\n    service {\n      name   = \"y\"\n      action = \"reload\"\n    }\n  }",
		"  handler \"svc_z\" {\n    service {\n      name   = \"z\"\n      action = \"restart\"\n    }\n  }\n}",
	} {
		if !strings.Contains(hcl, want) {
			t.Errorf("no %q in:\n%s", want, hcl)
		}
	}
	for _, not := range []string{"flush \"", "notify = [handler.svc_y, handler.svc_x]", "step \"stopped\" {\n    notify"} {
		if strings.Contains(hcl, not) {
			t.Errorf("%q in:\n%s", not, hcl)
		}
	}
}

// A listener whose entries Salt reads around another's stays for review;
// read one listener after the other, both convert.
func TestListenOrder(t *testing.T) {
	dir := t.TempDir()
	write := func(sls string) {
		if err := os.WriteFile(filepath.Join(dir, "l.sls"), []byte(sls), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	files := "a:\n  file.managed:\n    - name: /etc/a\n    - contents: a\nb:\n  file.managed:\n    - name: /etc/b\n    - contents: b\n"
	write(files + "s1:\n  service.running:\n    - listen:\n      - file: a\n" +
		"s2:\n  service.running:\n    - listen:\n      - file: b\nc:\n  file.managed:\n    - name: /etc/c\n    - contents: c\n    - listen_in:\n      - service: s1\n")
	res, err := Convert(dir, "l")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || res.Review[0].Task != "s1 (service.running)" || !strings.Contains(res.Review[0].Reason, "depends on which changed") {
		t.Errorf("review %v", res.Review)
	}
	write(files + "s1:\n  service.running:\n    - listen:\n      - file: a\n      - file: b\n" +
		"s2:\n  service.running:\n    - listen:\n      - file: b\n")
	if res, err = Convert(dir, "l"); err != nil || len(res.Review) != 0 ||
		!strings.Contains(string(res.HCL), "handler \"s1\" {\n    service {\n      name   = \"s1\"\n      action = \"restart\"\n    }\n  }\n\n  handler \"s2\"") {
		t.Errorf("review %v, err %v:\n%s", res.Review, err, res.HCL)
	}
}

// Salt's guards against the one unless they become: any onlyif failing,
// every unless passing or every creates path there skips the command.
func TestCmdGuards(t *testing.T) {
	for _, tc := range []struct{ args, want string }{
		{"    - creates: /a\n", "creates = \"/a\""},
		{"    - creates: [/a, /b c]\n", "unless  = \"cd /root || exit; ( [ -e /a ] && [ -e '/b c' ] )\""},
		{"    - unless: [test -e /a, test -e /b]\n", "unless  = \"cd /root || exit; ( ( test -e /a ) && ( test -e /b ) )\""},
		{"    - onlyif: test -e /a\n", "unless  = \"cd /root || exit; ! ( test -e /a )\""},
		{"    - onlyif: [a, b]\n    - creates: /c\n", "unless  = \"cd /root || exit; ! ( ( a ) && ( b ) ) || [ -e /c ]\""},
		{"    - cwd: \"/srv/it's\"\n    - unless: x\n", "command = \"cd '/srv/it'\\\\''s' || exit; run\"\n      unless  = \"cd '/srv/it'\\\\''s' || exit; ( x )\""},
		{"    - env: {A: b}\n    - creates: /a\n", "environment = {\n        A = \"b\"\n      }\n      creates = \"/a\""},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "c.sls"), []byte("run:\n  cmd.run:\n"+tc.args), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := Convert(dir, "c")
		if err != nil || len(res.Review) > 0 || !strings.Contains(string(res.HCL), tc.want) {
			t.Errorf("%q: review %v, err %v, want %q in:\n%s", tc.args, res.Review, err, tc.want, res.HCL)
		}
	}
}
