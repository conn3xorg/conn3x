// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package chef

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/convert/chef/ruby"
)

// cmdStep is what a converted command step sets, by its resource's title.
type cmdStep struct {
	title, command, unless, creates, user string
	env                                   map[string]string
}

// cmdSteps converts each resource of src, an execute or bash recipe, with
// stepOf, keeping a step left for review only because its guards are all
// only_if, to check it as well. Every other review is in why, by title.
func cmdSteps(t *testing.T, src string) (steps []cmdStep, why map[string]string) {
	t.Helper()
	f := ruby.Read(src)
	if len(f.Refused) > 0 {
		t.Fatalf("%+v", f.Refused)
	}
	why = map[string]string{}
	for _, s := range f.Stmts {
		st, r := (&conv{}).stepOf("r.rb", s)
		title := s.Args[0].Str
		if r != "" && r != onlyIfOnly {
			why[title] = r
			continue
		}
		c := cmdStep{title: title, env: map[string]string{}}
		for _, a := range st.attrs {
			switch a.k {
			case "command":
				c.command = a.v.AsString()
			case "unless":
				c.unless = a.v.AsString()
			case "creates":
				c.creates = a.v.AsString()
			case "user":
				c.user = a.v.AsString()
			case "environment":
				for n, e := range a.v.AsValueMap() {
					c.env[n] = e.AsString()
				}
			default:
				t.Fatalf("%s sets %s", title, a.k)
			}
		}
		steps = append(steps, c)
	}
	return steps, why
}

// run runs script with shell, named as Ruby names it for Chef, in dir,
// with env added, and says whether it exited 0.
func run(t *testing.T, shell, dir, script string, env map[string]string) bool {
	t.Helper()
	cmd := exec.Command("/bin/"+shell, "-c", script)
	cmd.Args[0], cmd.Dir = shell, dir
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

// skips is whether a command step skips its command on this host: while
// its creates path exists, or its unless, run with /bin/sh, succeeds.
func (s cmdStep) skips(t *testing.T) bool {
	if s.creates != "" {
		_, err := os.Stat(s.creates)
		return err == nil
	}
	return run(t, "sh", ".", s.unless, s.env)
}

func readRecipe(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(cookbooks, "guards", "recipes", name+".rb"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestGuardsMatchCinc holds the converted command steps to what Cinc
// Client did with the guards cookbook, as chef.gen.sh recorded it in
// guards.cinc.json: each step runs on a fresh host exactly when Cinc ran
// the resource, its creates and unless checked here with sh as a command
// step checks them; bash goes on past a failing line with the flags
// Cinc's did; and a plain command runs through sh. Each resource left for
// review is one whose guard Chef runs as the unless can't.
func TestGuardsMatchCinc(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "guards.cinc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cinc map[string]struct {
		OK  bool     `json:"ok"`
		Log []string `json:"log"`
	}
	if err := json.Unmarshal(b, &cinc); err != nil {
		t.Fatal(err)
	}
	if want := []string{"guards::default", "guards::flags", "guards::shell", "guards::user"}; !slices.Equal(slices.Sorted(maps.Keys(cinc)), want) {
		t.Fatalf("guards.cinc.json has %v", slices.Sorted(maps.Keys(cinc)))
	}

	t.Run("guards::default", func(t *testing.T) {
		steps, why := cmdSteps(t, readRecipe(t, "default"))
		// Whether Cinc ran each resource left for review, and why a step
		// couldn't do the same.
		review := map[string]struct {
			ran bool
			why string
		}{
			// The guard saw no G, with guard_interpreter :default, which is
			// bash's default; an unless would see it.
			"g24": {true, "has a not_if at line 147 that Chef runs with an environment other than the resource's"},
			"g25": {true, "has a not_if at line 153 that Chef runs with an environment other than the resource's"},
			// The guard's own environment replaced the resource's.
			"g27": {true, "has an only_if at line 166 that Chef runs with an environment other than the resource's"},
			// The guard ran as nobody.
			"g30": {false, "runs as nobody, and Chef runs its only_if at line 189 as that user too"},
		}
		if !slices.Equal(slices.Sorted(maps.Keys(why)), slices.Sorted(maps.Keys(review))) {
			t.Fatalf("review %+v", why)
		}
		ran := cinc["guards::default"].Log
		for title, r := range review {
			if !strings.HasPrefix(why[title], r.why) {
				t.Errorf("%s: %s", title, why[title])
			}
			if slices.Contains(ran, title) != r.ran {
				t.Errorf("Cinc ran %s: %v", title, !r.ran)
			}
		}
		var got, want []string
		for _, s := range steps {
			if !s.skips(t) {
				got = append(got, s.title)
			}
		}
		for _, title := range ran {
			if review[title].why == "" {
				want = append(want, title)
			}
		}
		if !cinc["guards::default"].OK || !slices.Equal(got, want) {
			t.Errorf("steps run %v, Cinc ran %v", got, want)
		}
	})

	// Each command writes to $OUT, sent here to a temporary file.
	for _, recipe := range []string{"flags", "shell"} {
		t.Run("guards::"+recipe, func(t *testing.T) {
			steps, why := cmdSteps(t, readRecipe(t, recipe))
			if len(steps) != 1 || len(why) > 0 {
				t.Fatalf("%+v %+v", steps, why)
			}
			out := filepath.Join(t.TempDir(), "log")
			env := maps.Clone(steps[0].env)
			env["OUT"] = out
			if !run(t, "sh", ".", steps[0].command, env) {
				t.Fatal("the command failed")
			}
			b, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			got, rec := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n"), cinc["guards::"+recipe]
			if !rec.OK || !slices.Equal(got, rec.Log) {
				t.Errorf("the step logs %q, Cinc %q", got, rec.Log)
			}
		})
	}

	t.Run("guards::user", func(t *testing.T) {
		res, err := Convert(filepath.Join(cookbooks, "guards"), "guards::user", []string{cookbooks})
		if err != nil {
			t.Fatal(err)
		}
		steps, _ := cmdSteps(t, readRecipe(t, "user"))
		if len(steps) != 1 || steps[0].user != "nobody" || !slices.Equal(cinc["guards::user"].Log, []string{"nobody HOME=/root"}) ||
			!strings.Contains(string(res.HCL), "with chef-client's own HOME, as Cinc did with root's") {
			t.Errorf("Cinc logged %q\n%s", cinc["guards::user"].Log, res.HCL)
		}
	})
}

// TestGuardsJoinAsChefRuns runs each guard of each combination alone, as
// Chef does, in / with sh -c (bash -c for guard_interpreter :bash), to
// say whether Chef would skip the command, and requires the converted
// step's unless, run with /bin/sh, to say the same. On the CI hosts
// /bin/sh is dash. Among them are guards that are syntax errors, set -e
// and a bare exit, which joined into one shell would change the others.
func TestGuardsJoinAsChefRuns(t *testing.T) {
	type guard struct{ kind, text string }
	n := func(s string) guard { return guard{"not_if", s} }
	o := func(s string) guard { return guard{"only_if", s} }
	broken := []string{"diff <(echo a) <(echo a)", "grep -q x <<< x", "fi", "done", "}", "if true", "{ true", "true ;;", "!",
		"echo ${x", "true >", "()", "echo 'a", `test -e /x\`, "echo $(date", "| true", "true &&", "; true", "echo a)"}
	cases := [][]guard{
		{n("true")}, {n("false")}, {o("true")}, {o("false")},
		{n("false"), n("true")}, {n("false"), o("true"), o("false")}, {n("true"), o("true")},
		{n("set -e; false; true"), n("false")},
		{n("false"), o("exit")},
		{o("false; exit")}, {n("exit 3")}, {n("true # comment")}, {n("true\nfalse")}, {n("false\ntrue")},
		{n("test 'a b' = \"a b\"")}, {n(`test "$(pwd)" = /`)},
	}
	for _, b := range broken {
		cases = append(cases, []guard{n(b)}, []guard{o(b)}, []guard{n(b), n("false")}, []guard{n("false"), o(b)})
	}
	for _, creates := range []string{"/", "/nonexistent-conn3x"} {
		for _, gs := range cases {
			for _, bash := range []bool{false, true} {
				src := "execute 'x' do\n  command 'true'\n  creates '" + creates + "'\n"
				if bash {
					src += "  guard_interpreter :bash\n"
				}
				for _, g := range gs {
					src += "  " + g.kind + " '" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(g.text) + "'\n"
				}
				src += "end\n"
				t.Run(src, func(t *testing.T) {
					shell := map[bool]string{false: "sh", true: "bash"}[bash]
					_, err := os.Stat(creates)
					chef := err == nil
					for _, g := range gs {
						ok := run(t, shell, "/", g.text, nil)
						chef = chef || g.kind == "not_if" && ok || g.kind == "only_if" && !ok
					}
					steps, why := cmdSteps(t, src)
					if len(why) > 0 || len(steps) != 1 {
						t.Fatalf("%+v", why)
					}
					if got := steps[0].skips(t); got != chef {
						t.Errorf("the step skips: %v, Chef: %v, with unless %q", got, chef, steps[0].unless)
					}
				})
			}
		}
	}
}
