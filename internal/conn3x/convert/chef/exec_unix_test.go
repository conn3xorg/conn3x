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

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// commandStep is a converted command step, by its resource's title.
type commandStepAttrs struct {
	title, command, unless, creates, user string
	env                                   map[string]string
}

func commandSteps(t *testing.T, src []byte) []commandStepAttrs {
	t.Helper()
	f, diags := hclsyntax.ParseConfig(src, "main.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	var out []commandStepAttrs
	for _, cb := range f.Body.(*hclsyntax.Body).Blocks {
		for _, sb := range cb.Body.Blocks {
			if sb.Type != "step" || sb.Body.Blocks[0].Type != "command" {
				continue
			}
			title, _, _ := strings.Cut(sb.Labels[0], "_")
			s := commandStepAttrs{title: title, env: map[string]string{}}
			for k, a := range sb.Body.Blocks[0].Body.Attributes {
				v, diags := a.Expr.Value(nil)
				if diags.HasErrors() {
					t.Fatal(diags)
				}
				switch k {
				case "command":
					s.command = v.AsString()
				case "unless":
					s.unless = v.AsString()
				case "creates":
					s.creates = v.AsString()
				case "user":
					s.user = v.AsString()
				case "environment":
					for n, e := range v.AsValueMap() {
						s.env[n] = e.AsString()
					}
				default:
					t.Fatalf("%s sets %s", sb.Labels[0], k)
				}
			}
			out = append(out, s)
		}
	}
	return out
}

// sh runs script as a command step does, with /bin/sh, named sh as Ruby
// names it for Chef, with env added, and says whether it exited 0.
func sh(script string, env map[string]string) error {
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Args[0] = "sh"
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	return cmd.Run()
}

// TestGuardsMatchCinc holds the converted command steps to what Cinc
// Client did with the guards cookbook, as chef.gen.sh recorded it in
// guards.cinc.json: each converted step runs on a fresh host exactly when
// Cinc ran the resource, its creates and unless checked here with sh as a
// command step checks them; bash goes on past a failing line with the
// flags Cinc's did; and a plain command runs through sh. Each resource
// left for review is one whose guard Chef runs as the unless can't.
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
	convertRecipe := func(recipe string) []commandStepAttrs {
		t.Helper()
		res, err := Convert(filepath.Join(cookbooks, "guards"), recipe, []string{cookbooks})
		if err != nil {
			t.Fatal(err)
		}
		if recipe != "guards::default" && len(res.Review) > 0 {
			t.Fatalf("%+v", res.Review)
		}
		return commandSteps(t, res.HCL)
	}

	t.Run("guards::default", func(t *testing.T) {
		res, err := Convert(filepath.Join(cookbooks, "guards"), "guards::default", []string{cookbooks})
		if err != nil {
			t.Fatal(err)
		}
		// Whether Cinc ran each resource left for review, and why a step
		// couldn't do the same.
		review := map[string]struct {
			ran bool
			why string
		}{
			// The guard saw no G, with guard_interpreter :default, which is
			// bash's default; an unless would see it.
			"execute[g24]": {true, "has a not_if at line 147 that Chef runs with an environment other than the resource's"},
			"bash[g25]":    {true, "has a not_if at line 153 that Chef runs with an environment other than the resource's"},
			// The guard's own environment replaced the resource's.
			"execute[g27]": {true, "has an only_if at line 166 that Chef runs with an environment other than the resource's"},
			// The guard ran as nobody.
			"execute[g30]": {false, "runs as nobody, and Chef runs its only_if at line 189 as that user too"},
		}
		got := map[string]string{}
		for _, r := range res.Review {
			got[r.Task] = r.Reason
		}
		if !slices.Equal(slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(review))) {
			t.Fatalf("review %+v", res.Review)
		}
		ran := cinc["guards::default"].Log
		for task, r := range review {
			if !strings.HasPrefix(got[task], r.why) {
				t.Errorf("%s: %s", task, got[task])
			}
			title := strings.TrimSuffix(task[strings.Index(task, "[")+1:], "]")
			if slices.Contains(ran, title) != r.ran {
				t.Errorf("Cinc ran %s: %v", title, !r.ran)
			}
		}
		var steps []string
		for _, s := range commandSteps(t, res.HCL) {
			skip := false
			if s.creates != "" {
				_, err := os.Stat(s.creates)
				skip = err == nil
			}
			if s.unless != "" {
				var exit *exec.ExitError
				err := sh(s.unless, s.env)
				if err != nil && !errors.As(err, &exit) {
					t.Fatal(err)
				}
				skip = err == nil
			}
			if !skip {
				steps = append(steps, s.title)
			}
		}
		var want []string
		for _, title := range ran {
			if _, ok := review["execute["+title+"]"]; !ok && review["bash["+title+"]"].why == "" {
				want = append(want, title)
			}
		}
		if !cinc["guards::default"].OK || !slices.Equal(steps, want) {
			t.Errorf("steps run %v, Cinc ran %v", steps, want)
		}
	})

	// Each command writes to $OUT, sent here to a temporary file.
	run := func(t *testing.T, recipe string) []string {
		steps := convertRecipe(recipe)
		if len(steps) != 1 {
			t.Fatalf("%+v", steps)
		}
		out := filepath.Join(t.TempDir(), "log")
		env := maps.Clone(steps[0].env)
		env["OUT"] = out
		if err := sh(steps[0].command, env); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	}
	for _, recipe := range []string{"guards::flags", "guards::shell"} {
		t.Run(recipe, func(t *testing.T) {
			if got := run(t, recipe); !cinc[recipe].OK || !slices.Equal(got, cinc[recipe].Log) {
				t.Errorf("the step logs %q, Cinc %q", got, cinc[recipe].Log)
			}
		})
	}

	t.Run("guards::user", func(t *testing.T) {
		res, err := Convert(filepath.Join(cookbooks, "guards"), "guards::user", []string{cookbooks})
		if err != nil {
			t.Fatal(err)
		}
		steps := commandSteps(t, res.HCL)
		if len(steps) != 1 || steps[0].user != "nobody" || !slices.Equal(cinc["guards::user"].Log, []string{"nobody HOME=/root"}) ||
			!strings.Contains(string(res.HCL), "with chef-client's own HOME, as Cinc did with root's") {
			t.Errorf("Cinc logged %q\n%s", cinc["guards::user"].Log, res.HCL)
		}
	})
}
