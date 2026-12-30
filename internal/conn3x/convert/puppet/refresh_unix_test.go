// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package puppet

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

type refreshRun struct {
	Name, Before string
	OK           bool
	Changed, Log []string
}

func readRefresh(t *testing.T) map[string][]refreshRun {
	t.Helper()
	b, err := os.ReadFile("testdata/refresh.openvox.json")
	if err != nil {
		t.Fatal(err)
	}
	var ov map[string][]refreshRun
	if err := json.Unmarshal(b, &ov); err != nil {
		t.Fatal(err)
	}
	return ov
}

// TestRefreshMatchesOpenVox plays each class of the refresh fixture,
// converted, through the runs puppet.gen.sh recorded in
// refresh.openvox.json, the host changed before each as it changed its
// own. A step changes where OpenVox's resource did, a service step
// starting or stopping its service as the record's init scripts log it;
// a handler runs at its flush, or at the end, in the order written, a
// restart logging a stop of a running service and a start, a try-restart
// only of a running one, and a command handler run with sh. That gives
// OpenVox's log, but for the restarts the note on a service started in
// the same run owns up to, which are counted.
func TestRefreshMatchesOpenVox(t *testing.T) {
	ov := readRefresh(t)
	extras := map[string]int{"basic": 2, "execs": 0, "many": 1, "from": 1, "klass": 2, "stopped": 0}
	if got := slices.Sorted(maps.Keys(ov)); len(got) != len(extras)+11 {
		t.Fatalf("refresh.openvox.json has %v", got)
	}
	for class, want := range extras {
		t.Run(class, func(t *testing.T) {
			runs := ov["refresh::"+class]
			if len(runs) == 0 {
				t.Fatalf("no runs of refresh::%s recorded", class)
			}
			res, err := ConvertClass("testdata/refresh", "refresh::"+class)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Review) > 0 {
				t.Fatalf("review %v", res.Review)
			}
			f, diags := hclsyntax.ParseConfig(res.HCL, "refresh.tf", hcl.InitialPos)
			if diags.HasErrors() {
				t.Fatal(diags)
			}
			dir := t.TempDir()
			type item struct {
				kind, label, block, name, state, action, command string
				notify                                           []string
			}
			var items, handlers []item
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
						it.block, it.name, it.state, it.action = m.Type, str(m, "name"), str(m, "state"), str(m, "action")
						it.command = strings.ReplaceAll(str(m, "command"), fixtureDir, dir)
					}
					if a := st.Body.Attributes["notify"]; a != nil {
						for _, tr := range a.Expr.Variables() {
							it.notify = append(it.notify, tr[1].(hcl.TraverseAttr).Name)
						}
					}
					if it.kind == "handler" {
						handlers = append(handlers, it)
					} else {
						items = append(items, it)
					}
				}
			}
			noted := map[string]bool{}
			for _, n := range res.Notes {
				if n.Reason == extraRestart {
					noted[n.Task] = true
				}
			}
			running := map[string]bool{}
			skipped := map[string]bool{}
			n := 0
			for _, run := range runs {
				for _, cmd := range strings.Split(run.Before, ",") {
					w := strings.Split(cmd, "_")
					for _, a := range w[1:] {
						switch w[0] {
						case "up", "down":
							running[a] = w[0] == "up"
						case "touch":
							if err := os.WriteFile(filepath.Join(dir, a), nil, 0o644); err != nil {
								t.Fatal(err)
							}
						case "rm":
							if err := os.Remove(filepath.Join(dir, a)); err != nil {
								t.Fatal(err)
							}
						}
					}
				}
				changed := map[string]bool{}
				for _, ref := range run.Changed {
					typ, title, _ := strings.Cut(strings.TrimSuffix(ref, "]"), "[")
					changed[convert.Slug(strings.ToLower(typ)+"_"+title)] = true
				}
				var log []string
				started := map[string]bool{} // the services a step started in this run
				act := func(h item) {
					switch {
					case h.block == "command":
						sh(t, h.command, nil)
						b, err := os.ReadFile(filepath.Join(dir, "log"))
						if err != nil && !os.IsNotExist(err) {
							t.Fatal(err)
						}
						if len(b) > 0 {
							log = append(log, strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")...)
						}
						os.Remove(filepath.Join(dir, "log"))
					case started[h.name]:
						// OpenVox doesn't restart it; the note says so.
						n++
						skipped["Service["+h.name+"]"] = true
					case h.action == "try-restart" && !running[h.name]:
					default:
						if running[h.name] {
							log = append(log, h.name+" stop")
						}
						log = append(log, h.name+" start")
						running[h.name] = true
					}
				}
				var pending []string
				flush := func() {
					for _, h := range handlers {
						if slices.Contains(pending, h.label) {
							act(h)
						}
					}
					pending = nil
				}
				for _, it := range items {
					if it.kind == "flush" {
						flush()
						continue
					}
					ch := changed[it.label]
					if it.block == "service" {
						up := it.state == "started"
						if ch != (running[it.name] != up) {
							t.Errorf("%s: step %s changes %v, OpenVox's resource %v", run.Name, it.label, !ch, ch)
						}
						if ch {
							log = append(log, it.name+map[bool]string{true: " start", false: " stop"}[up])
							running[it.name], started[it.name] = up, up
						}
					}
					if ch {
						for _, h := range it.notify {
							if !slices.Contains(pending, h) {
								pending = append(pending, h)
							}
						}
					}
				}
				flush()
				if !run.OK || strings.Join(log, "|") != strings.Join(run.Log, "|") {
					t.Errorf("%s: the circuit logs %q, OpenVox %q (ok %v)", run.Name, log, run.Log, run.OK)
				}
			}
			if n != want {
				t.Errorf("%d restarts OpenVox skipped, want %d", n, want)
			}
			if !maps.Equal(noted, skipped) {
				t.Errorf("the note on the extra restart is on %v, and OpenVox skipped the restart of %v", noted, skipped)
			}
		})
	}
}

// An exec refreshed without refreshonly runs again on each refresh, as
// OpenVox's did, so it stays for review.
func TestRefreshAgainForReview(t *testing.T) {
	runs := readRefresh(t)["refresh::again"]
	for _, run := range runs {
		want := []string{"plain"}
		if slices.Contains(run.Changed, "File[/srv/conn3x-fixture/p.conf]") {
			want = append(want, "plain")
		}
		if !slices.Equal(run.Log, want) {
			t.Errorf("%s: OpenVox logged %q, want %q", run.Name, run.Log, want)
		}
	}
	res, err := ConvertClass("testdata/refresh", "refresh::again")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || res.Review[0].Task != "Exec[plain]" || !strings.Contains(res.Review[0].Reason, "again on each refresh") {
		t.Errorf("review %v", res.Review)
	}
}

// A refreshed package passes the refresh on, as OpenVox's did, alone and
// through a class that contains it: the service restarts when only the
// file changed. A step changes only for its own changes, so the package
// and the service stay for review.
func TestRefreshPassedOnForReview(t *testing.T) {
	ov := readRefresh(t)
	for _, class := range []string{"chain", "through"} {
		runs := ov["refresh::"+class]
		if len(runs) != 3 || runs[2].Name != "drift" || !slices.Equal(runs[2].Log, []string{"a stop", "a start"}) || slices.Contains(runs[2].Changed, "Package[coreutils]") {
			t.Fatalf("%s: OpenVox recorded %+v", class, runs)
		}
		res, err := ConvertClass("testdata/refresh", "refresh::"+class)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range res.Review {
			got = append(got, r.Task)
		}
		if !slices.Equal(got, []string{"Package[coreutils]", "Service[a]"}) || !strings.Contains(res.Review[0].Reason, "Puppet passes a refresh on") {
			t.Errorf("%s: review %v", class, res.Review)
		}
	}
}

// Which types OpenVox passed a refresh through, from a file that drifted
// to service a, and how the converter takes each: a step for those that
// don't pass one on, review for those that do. A class or a defined
// type's instance holding only a file doesn't pass one on.
func TestRefreshPassesOnMatchesOpenVox(t *testing.T) {
	ov := readRefresh(t)
	b, err := os.ReadFile("testdata/passes.openvox.json")
	if err != nil {
		t.Fatal(err)
	}
	var mods map[string][]refreshRun
	if err := json.Unmarshal(b, &mods); err != nil {
		t.Fatal(err)
	}
	maps.Copy(ov, mods)
	passes := map[string]bool{"file": false, "package": true, "exec": true, "service": true, "user": false, "group": false, "class": false, "define": false,
		"cron": false, "host": false, "yumrepo": false, "apt": false, "vcsrepo": false}
	if len(mods) != 5 {
		t.Fatalf("passes.openvox.json has %d classes", len(mods))
	}
	for typ, want := range passes {
		runs := ov["refresh::pass_"+typ]
		if len(runs) != 2 || runs[1].Name != "drift" {
			t.Fatalf("%s: OpenVox recorded %+v", typ, runs)
		}
		if got := slices.Contains(runs[1].Log, "a start"); got != want {
			t.Errorf("%s: OpenVox restarted a %v, want %v: %q", typ, got, want, runs[1].Log)
		}
		name := map[string]string{"apt": "apt::source"}[typ]
		if name == "" {
			name = typ
		}
		if typ != "class" && typ != "define" && keepsRefresh[name] == want {
			t.Errorf("%s: keepsRefresh %v, and OpenVox passed the refresh on %v", typ, keepsRefresh[name], want)
		}
		res, err := ConvertClass("testdata/refresh", "refresh::pass_"+typ)
		if err != nil {
			t.Fatal(err)
		}
		passed := false
		for _, r := range res.Review {
			passed = passed || strings.Contains(r.Reason, "refreshes another resource")
		}
		if passed != want {
			t.Errorf("%s: review %v", typ, res.Review)
		}
		// Those that keep a refresh and convert notify a's handler only
		// for their own changes.
		if converts := map[string]bool{"file": true, "user": true, "group": true, "cron": true, "host": true, "class": true, "define": true}; converts[typ] {
			if len(res.Review) > 0 || !strings.Contains(string(res.HCL), "notify = [handler.service_a]") {
				t.Errorf("%s: review %v:\n%s", typ, res.Review, res.HCL)
			}
		}
	}
}
