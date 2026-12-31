// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package puppet

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// execStep is what a converted command step sets, with fixtureDir moved to
// a temporary directory.
type execStep struct {
	title, command, unless, creates, user string
	env                                   map[string]string
	attempts                              int
	notes                                 []string
}

// execSteps converts class guards::name of testdata/guards, keeping a step
// left for review only because its guards are all onlyif, to check it as
// well. Every other review is in why, by title; failed is why Puppet
// refuses the catalog, if it does.
func execSteps(t *testing.T, name, dir string) (steps []execStep, why map[string]string, failed string) {
	t.Helper()
	c, err := compileClass("testdata/guards", "guards::"+name, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.root.Close()
	if c.failed != "" {
		return nil, nil, c.failed
	}
	moved := func(s string) string { return strings.ReplaceAll(s, fixtureDir, dir) }
	why = map[string]string{}
	for _, r := range c.sorted {
		block, attrs, w := c.step(r)
		if w != "" && w != onlyIfOnlyWhy {
			why[r.title] = w
			continue
		}
		if block != "command" {
			t.Fatalf("%s is a %s", r.title, block)
		}
		s := execStep{title: r.title, env: map[string]string{}, attempts: 1, notes: r.notes}
		for _, a := range attrs {
			switch a.k {
			case "command":
				s.command = moved(a.v.AsString())
			case "unless":
				s.unless = moved(a.v.AsString())
			case "creates":
				s.creates = moved(a.v.AsString())
			case "user":
				s.user = a.v.AsString()
			case "environment":
				for k, v := range a.v.AsValueMap() {
					s.env[k] = v.AsString()
				}
			default:
				t.Fatalf("%s sets %s", r.title, a.k)
			}
		}
		if r.retry != nil {
			n, _ := r.retry[0].v.AsBigFloat().Int64()
			s.attempts = int(n)
		}
		steps = append(steps, s)
	}
	return steps, why, ""
}

// sh runs script with /bin/sh, with env added, and says whether it exited 0.
func sh(t *testing.T, script string, env map[string]string) bool {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return err == nil
}

// apply does what a command step does on its first apply: up to attempts
// tries, each after checking the guards, which skip it while its creates
// path exists or its unless succeeds.
func (s execStep) apply(t *testing.T) {
	for range s.attempts {
		if s.creates != "" {
			if _, err := os.Stat(s.creates); err == nil {
				return
			}
		}
		if s.unless != "" && sh(t, s.unless, s.env) {
			return
		}
		if sh(t, s.command, s.env) {
			return
		}
	}
}

// TestGuardsMatchOpenVox holds the converted command steps to what
// OpenVox did with the guards fixture module, as puppet.gen.sh recorded it
// in guards.openvox.json: applied in order on a fresh host, with their
// creates and unless checked with sh as a command step checks them, the
// steps log what OpenVox's execs logged, each in the directory, with the
// PATH and environment, and with the words OpenVox's had, and as many
// tries. Each resource left for review is one Puppet runs as no step can,
// and each catalog Puppet refused is refused.
func TestGuardsMatchOpenVox(t *testing.T) {
	b, err := os.ReadFile("testdata/guards.openvox.json")
	if err != nil {
		t.Fatal(err)
	}
	var ov map[string]struct {
		OK  bool     `json:"ok"`
		Log []string `json:"log"`
	}
	if err := json.Unmarshal(b, &ov); err != nil {
		t.Fatal(err)
	}
	review := map[string]map[string]string{
		"table":   {"none": "has no unless, onlyif, creates or refreshonly"},
		"order":   {},
		"missing": {},
		"run":     {},
		"tries":   {},
		"home":    {},
		"builtin": {"export A; echo builtin >> /srv/conn3x-fixture/log": `has a command that starts with "export", which Puppet looks up on path`},
	}
	refused := map[string]string{"unqualified": `has "echo" to run`, "unqualified_guard": `has "false" to run`}
	var classes []string
	for k := range ov {
		classes = append(classes, strings.TrimPrefix(k, "guards::"))
	}
	want := append(slices.Collect(maps.Keys(review)), slices.Collect(maps.Keys(refused))...)
	slices.Sort(want)
	slices.Sort(classes)
	if !slices.Equal(classes, want) {
		t.Fatalf("guards.openvox.json has %v", classes)
	}
	for _, class := range classes {
		t.Run(class, func(t *testing.T) {
			rec := ov["guards::"+class]
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "there"), 0o755); err != nil {
				t.Fatal(err)
			}
			steps, why, failed := execSteps(t, class, dir)
			if r, ok := refused[class]; ok {
				if rec.OK || len(rec.Log) > 0 || !strings.Contains(failed, r) || !strings.Contains(failed, "so Puppet refuses the catalog") {
					t.Errorf("OpenVox: %+v; the converter: %q", rec, failed)
				}
				return
			}
			if failed != "" {
				t.Fatal(failed)
			}
			if !slices.Equal(slices.Sorted(maps.Keys(why)), slices.Sorted(maps.Keys(review[class]))) {
				t.Fatalf("review %+v", why)
			}
			for title, w := range review[class] {
				if !strings.HasPrefix(why[title], w) {
					t.Errorf("%s: %s", title, why[title])
				}
			}
			for _, s := range steps {
				if class == "order" {
					// The guards log once, as the unless runs them once.
					sh(t, s.unless, s.env)
					continue
				}
				s.apply(t)
			}
			b, err := os.ReadFile(filepath.Join(dir, "log"))
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			var got []string
			if len(b) > 0 {
				got = strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
			}
			// What a resource left for review logged in OpenVox isn't the
			// steps' to log.
			var want []string
			for _, l := range rec.Log {
				if _, ok := review[class][strings.Fields(l)[0]]; !ok {
					want = append(want, l)
				}
			}
			if class == "tries" {
				// Puppet checked the guard once, a step before each try, as
				// its note says.
				if !slices.Equal(want, []string{"guard", "try", "try", "try"}) {
					t.Errorf("OpenVox logged %q", want)
				}
				got, want = slices.DeleteFunc(got, func(l string) bool { return l == "guard" }), want[1:]
			}
			if class == "missing" {
				for _, s := range steps {
					if !slices.Contains(s.notes, missingNote) {
						t.Errorf("%s has no note for a guard that exits 127", s.title)
					}
				}
			}
			// home's and missing's differ, as their notes say; home can't
			// run as nobody here.
			if class != "home" && class != "missing" && !slices.Equal(got, want) {
				t.Errorf("the steps log %q, OpenVox %q", got, want)
			}
			// A failed exec fails OpenVox's run; Puppet goes on past it, and
			// the class's review says why.
			if rec.OK != (class != "builtin" && class != "missing") {
				t.Errorf("OpenVox's run succeeded: %v", rec.OK)
			}
			if class == "home" {
				if len(steps) != 2 || steps[0].user != "" || steps[1].user != "nobody" ||
					!slices.Contains(steps[0].notes, homeNote) || !slices.Contains(steps[1].notes, userHomeNote) ||
					!slices.Equal(rec.Log, []string{"root root HOME= USER= LOGNAME=", "nobody nobody HOME= USER= LOGNAME="}) {
					t.Errorf("OpenVox logged %q; steps %+v", rec.Log, steps)
				}
			}
			if class == "tries" && (len(steps) != 1 || steps[0].attempts != 3 || !slices.Contains(steps[0].notes, retryNote)) {
				t.Errorf("%+v", steps)
			}
		})
	}
}

// TestGuardsJoinAsPuppetRuns runs each guard of each combination alone,
// with sh, to say whether Puppet would skip the command: where creates
// exists, any unless succeeds or any onlyif fails. The converted step's
// unless, run with /bin/sh, has to say the same. Among them are guards
// that exit or set -e, which joined into one shell would change the
// others, and ones that aren't whole shell text.
func TestGuardsJoinAsPuppetRuns(t *testing.T) {
	type g struct{ k, text string }
	u := func(s string) g { return g{"unless", s} }
	o := func(s string) g { return g{"onlyif", s} }
	cases := [][]g{
		{u("true")}, {u("false")}, {u("false"), u("true")}, {u("false"), u("false")},
		{u("false"), o("true"), o("false")}, {u("false"), o("true"), o("true")}, {u("true"), o("false")},
		{u("set -e; false; true"), u("false")}, {u("false"), o("exit")}, {u("exit 3"), u("true")},
		{u("false; exit"), o("true")}, {u("test 'a b' = \"a b\"")}, {u("test \"$(pwd)\" = /")},
		{u("true | false")}, {u("false || true")}, {u("true && false"), o("true")},
	}
	broken := []string{"echo 'a", "echo a)", "true &&", "| true", "; true", "true # comment", "true\nfalse", "echo $(date", `test -e /x\`}
	for _, b := range broken {
		cases = append(cases, []g{u(b)}, []g{u("false"), o(b)})
	}
	str := func(s string) pp.Value { return pp.Value{Kind: pp.String, Str: s} }
	for _, creates := range []string{"", "/", "/nonexistent-conn3x"} {
		for _, gs := range cases {
			// provider => shell runs each guard with sh -c, words unchecked.
			attrs := map[string]pp.Value{"provider": str("shell")}
			if creates != "" {
				attrs["creates"] = str(creates)
			}
			skip := false
			if _, err := os.Stat(creates); creates != "" && err == nil {
				skip = true
			}
			byKind := map[string][]pp.Value{}
			for _, x := range gs {
				byKind[x.k] = append(byKind[x.k], str(x.text))
				ok := sh(t, "cd / || exit; "+x.text, nil)
				skip = skip || x.k == "unless" && ok || x.k == "onlyif" && !ok
			}
			for k, vs := range byKind {
				attrs[k] = pp.Value{Kind: pp.Array, Items: vs}
			}
			t.Run(fmt.Sprint(creates, gs), func(t *testing.T) {
				_, as, why := (&catalog{}).exec(&resource{typ: "exec", title: "/bin/true", attrs: attrs})
				if why != "" && why != onlyIfOnlyWhy {
					t.Fatal(why)
				}
				var unless string
				for _, a := range as {
					if a.k == "unless" {
						unless = a.v.AsString()
					}
				}
				if got := sh(t, unless, nil); got != skip {
					t.Errorf("the step skips: %v, Puppet: %v, with unless %q", got, skip, unless)
				}
			})
		}
	}
}
