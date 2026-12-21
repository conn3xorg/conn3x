// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"

	"github.com/opentofu/opentofu/internal/lang/funcs"
)

// A probe reading a value a set_fact defaults to from vars files some
// releases don't have converts, as geerlingguy.mysql's three do (#1690):
// it takes the caller's value when set and the release's otherwise, and a
// precondition stops a host loading none of the files, as Ansible stops
// on the undefined value. The early probe is a data source, the late one
// the circuit's probe block.
func TestProbeDefaultMissingForSomeReleases(t *testing.T) {
	res, err := ConvertRole(filepath.Join("testdata", "role", "probegap"))
	if err != nil {
		t.Fatal(err)
	}
	main := strings.Join(strings.Fields(string(res.Files["main.circuit.hcl"])), " ")
	if len(res.Review) != 0 {
		t.Fatalf("review %+v\n%s", res.Review, main)
	}
	for _, want := range []string{
		`data "conn3x_command" "gap_stat" { for_each = var.hosts command = var.probegap_path != null ? "[ -e '${replace(var.probegap_path, "'", "'\\''")}' ]`,
		`lifecycle { precondition { condition = var.probegap_path != null || contains(["debian/Debian-13.yml", "redhat/RedHat-10.yml"], local.vars_file[each.key]) error_message = "${each.key} loads none of the role's vars files that set probegap_path, so Ansible would stop here too. Set var.probegap_path for it." } }`,
		`probe "gap_run" { command = var.probegap_bin != null ? "exec '${replace(var.probegap_bin, "'", "'\\''")}' --version" : { "debian/Debian-13.yml" = "exec /usr/bin/false --version", "redhat/RedHat-10.yml" = "exec /usr/bin/true --version" }[local.vars_file[each.key]]`,
		`precondition { condition = var.probegap_bin != null || contains(["debian/Debian-13.yml", "redhat/RedHat-10.yml"], local.vars_file[each.key])`,
	} {
		if !strings.Contains(main, want) {
			t.Errorf("no %s in:\n%s", want, res.Files["main.circuit.hcl"])
		}
	}
	// The caller's value goes in a path and a command, so it's held to
	// what the release's own value is checked for.
	vars := strings.Join(strings.Fields(string(res.Files["variables.tf"])), " ")
	for _, want := range []string{
		`condition = var.probegap_path == null || startswith(var.probegap_path, "/")`,
		`condition = var.probegap_bin == null || !strcontains(var.probegap_bin, "$")`,
	} {
		if !strings.Contains(vars, want) {
			t.Errorf("no %s in:\n%s", want, res.Files["variables.tf"])
		}
	}
}

// What still stays: a release's value in Jinja, which Ansible doesn't stop
// on, a vars file an include the converter doesn't follow could load, and
// a probe reading two values the caller can set.
func TestProbeDefaultMissingStays(t *testing.T) {
	read := func(n string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", "role", "probegap", n))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, c := range map[string]struct {
		file, old, new, want string
	}{
		"jinja": {"vars/RedHat-10.yml", "__probegap_bin: /usr/bin/true", `__probegap_bin: "{{ x }}"`,
			`refers to "probegap_bin", defaulted by a set_fact to __probegap_bin, which vars/RedHat-10.yml sets to a Jinja expression, and a probe needs it as plain text for every family`},
		"unfollowed": {"tasks/variables.yml", "- name: Define probegap_path.", "- include_vars: \"{{ lookup('env', 'X') }}\"\n- name: Define probegap_path.",
			`path refers to "probegap_path", which isn't a role variable the converter can fill in`},
		"two callers": {"tasks/main.yml", `command: "{{ probegap_bin }} --version"`, `command: "{{ probegap_bin }} {{ probegap_path }}"`,
			"combines several values the caller can set, which the converter can't write in a probe yet"},
	} {
		files := map[string]string{}
		for _, n := range []string{"defaults/main.yml", "vars/Debian-13.yml", "vars/RedHat-10.yml", "tasks/main.yml", "tasks/variables.yml"} {
			files[n] = string(read(n))
		}
		if !strings.Contains(files[c.file], c.old) {
			t.Fatalf("%s: no %q in %s", name, c.old, c.file)
		}
		files[c.file] = strings.Replace(files[c.file], c.old, c.new, 1)
		if name == "unfollowed" {
			// A file no followed include loads, which this one could.
			files["vars/extra.yml"] = "__probegap_path: /etc/extra\n"
		}
		res, err := ConvertRole(writeRole(t, files))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range res.Review {
			got = append(got, r.Reason)
		}
		if !slices.ContainsFunc(got, func(r string) bool { return strings.Contains(r, c.want) }) {
			t.Errorf("%s: want a reason with %q, got %q", name, c.want, got)
		}
	}
}

// TestProbeDefaultMissingMatchesAnsible converts testdata/role/probegap
// and, for each case in probegap.ansible.json, works out at plan what the
// circuit does with that host's facts and variables: which precondition
// stops it, or what its two probes read on this machine, and so which
// files its steps write. ansible-core 2.22.0 stopped on Debian 24 at the
// set_fact of the same value, before any task had changed the host, and
// left the same files everywhere else.
func TestProbeDefaultMissingMatchesAnsible(t *testing.T) {
	for _, p := range []string{"/usr/bin/true", "/usr/bin/false", "/etc/hosts"} {
		if _, err := os.Stat(p); err != nil {
			t.Skip(err)
		}
	}
	res, err := ConvertRole(filepath.Join("testdata", "role", "probegap"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join("testdata", "role", "probegap.ansible.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden struct {
		Ansible string
		Cases   map[string]struct {
			Family, Version string
			Vars            map[string]string
			Files           []string
			Failed          *struct {
				Task    string
				DirMade bool `json:"dir_made"`
			}
		}
	}
	if err := json.Unmarshal(b, &golden); err != nil {
		t.Fatal(err)
	}
	if golden.Ansible != "2.22.0" || len(golden.Cases) != 5 {
		t.Fatalf("goldens: %s, %d cases", golden.Ansible, len(golden.Cases))
	}
	// Each probe's command and precondition, in the order they're checked:
	// the data source at plan, then the circuit's probe.
	type probe struct {
		name           string
		cmd, cond, msg hclsyntax.Expression
	}
	var probes []probe
	read := func(name string, b *hclsyntax.Body) {
		p := probe{name: name, cmd: b.Attributes["command"].Expr}
		for _, lb := range b.Blocks {
			for _, pb := range lb.Body.Blocks {
				if pb.Type == "precondition" {
					p.cond, p.msg = pb.Body.Attributes["condition"].Expr, pb.Body.Attributes["error_message"].Expr
				}
			}
		}
		probes = append(probes, p)
	}
	for _, blk := range parseHCL(t, res.Files["main.circuit.hcl"]).Blocks {
		if blk.Type == "data" && blk.Labels[1] == "gap_stat" {
			read("gap_stat", blk.Body)
		}
	}
	for _, blk := range parseHCL(t, res.Files["main.circuit.hcl"]).Blocks {
		for _, pb := range blk.Body.Blocks {
			if pb.Type == "probe" && pb.Labels[0] == "gap_run" {
				read("gap_run", pb.Body)
			}
		}
	}
	if len(probes) != 2 || probes[0].cond == nil || probes[1].cond == nil {
		t.Fatalf("probes %+v in:\n%s", probes, res.Files["main.circuit.hcl"])
	}
	fns := map[string]function.Function{"replace": funcs.ReplaceFunc, "contains": stdlib.ContainsFunc}
	for k, c := range golden.Cases {
		// The vars file the host loads, as local.vars_file names it, or
		// its family's own entry when it loads none.
		file := strings.ToLower(c.Family) + "/"
		if _, err := os.Stat(filepath.Join("testdata", "role", "probegap", "vars", c.Family+"-"+c.Version+".yml")); err == nil {
			file += c.Family + "-" + c.Version + ".yml"
		}
		vars := map[string]cty.Value{"probegap_path": cty.NullVal(cty.String), "probegap_bin": cty.NullVal(cty.String)}
		for n, v := range c.Vars {
			vars[n] = cty.StringVal(v)
		}
		ctx := &hcl.EvalContext{Variables: map[string]cty.Value{
			"var":   cty.ObjectVal(vars),
			"local": cty.ObjectVal(map[string]cty.Value{"vars_file": cty.MapVal(map[string]cty.Value{"h": cty.StringVal(file)})}),
			"each":  cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal("h")}),
		}, Functions: fns}
		var stopped string
		exits := map[string]bool{}
		for _, p := range probes {
			ok, diags := p.cond.Value(ctx)
			if diags.HasErrors() {
				t.Fatalf("%s: %s", k, diags)
			}
			if ok.False() {
				msg, _ := p.msg.Value(ctx)
				stopped = msg.AsString()
				break
			}
			cmd, diags := p.cmd.Value(ctx)
			if diags.HasErrors() {
				t.Fatalf("%s: %s", k, diags)
			}
			exits[p.name] = exec.Command("sh", "-c", cmd.AsString()).Run() == nil
		}
		if c.Failed != nil {
			// Ansible stopped at the set_fact of the value the first
			// probe reads, before the directory step.
			want := strings.TrimSuffix(strings.TrimPrefix(c.Failed.Task, "Define "), ".")
			if stopped == "" || !strings.Contains(stopped, "set "+want+",") || c.Failed.DirMade {
				t.Errorf("%s: Ansible stopped at %q, the circuit's precondition says %q", k, c.Failed.Task, stopped)
			}
			continue
		}
		if stopped != "" {
			t.Errorf("%s: stopped with %q where Ansible ran", k, stopped)
			continue
		}
		files := []string{"stat-missing", "run-failed"}
		if exits["gap_stat"] {
			files[0] = "stat-found"
		}
		if exits["gap_run"] {
			files[1] = "run-passed"
		}
		slices.Sort(files)
		if !slices.Equal(files, c.Files) {
			t.Errorf("%s: the circuit writes %q, Ansible wrote %q", k, files, c.Files)
		}
	}
}
