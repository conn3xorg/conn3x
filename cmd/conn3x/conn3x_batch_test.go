// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/addrs"
	"github.com/opentofu/opentofu/internal/command"
	"github.com/opentofu/opentofu/internal/command/arguments"
	"github.com/opentofu/opentofu/internal/configs"
	"github.com/opentofu/opentofu/internal/plans"
)

func TestBatchPlanHosts(t *testing.T) {
	p, err := readBatchPlan([]byte(`{"resource_changes": [
		{"address": "conn3x_command.web__a[\"web10\"]", "mode": "managed", "name": "web__a", "index": "web10", "change": {"actions": ["create"]}},
		{"address": "conn3x_command.web__a[\"web2\"]", "mode": "managed", "name": "web__a", "index": "web2", "change": {"actions": ["no-op"]}},
		{"address": "conn3x_file.web__b[\"web2/x\"]", "mode": "managed", "name": "web__b", "index": "web2/x", "change": {"actions": ["update"]}},
		{"address": "conn3x_command.web__a[\"a/b\"]", "mode": "managed", "name": "web__a", "index": "a/b", "change": {"actions": ["no-op"]}},
		{"address": "conn3x_file.web__b[\"a/b/x\"]", "mode": "managed", "name": "web__b", "index": "a/b/x", "change": {"actions": ["create"]}},
		{"address": "conn3x_command.db__a[\"db1\"]", "mode": "managed", "name": "db__a", "index": "db1", "change": {"actions": ["create"]}},
		{"address": "data.conn3x_facts.web__f[\"web3\"]", "mode": "data", "name": "web__f", "index": "web3", "change": {"actions": ["read"]}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	// web__a doesn't loop, and web__b does.
	of := func(typ, name, key string) []string {
		if name != "web__b" {
			return []string{key}
		}
		var hs []string
		for i := range len(key) {
			if key[i] == '/' {
				hs = append(hs, key[:i])
			}
		}
		return hs
	}
	hosts, others := p.circuitHosts("web", of)
	if strings.Join(hosts, ",") != "a/b,web2,web10" {
		t.Errorf("hosts = %v", hosts)
	}
	if strings.Join(others, ",") != `conn3x_command.db__a["db1"]` {
		t.Errorf("others = %v", others)
	}
	// Without the configuration, a looping key's shortest reading.
	if hosts, _ := p.circuitHosts("web", nil); strings.Join(hosts, ",") != "a,web2,web10" {
		t.Errorf("hosts without the configuration = %v", hosts)
	}

	approved, _ := readBatchPlan([]byte(`{"resource_changes": [
		{"address": "a", "mode": "managed", "change": {"actions": ["update"]}},
		{"address": "b", "mode": "managed", "change": {"actions": ["create"]}}
	]}`))
	batch, _ := readBatchPlan([]byte(`{"resource_changes": [
		{"address": "a", "mode": "managed", "change": {"actions": ["update"]}},
		{"address": "b", "mode": "managed", "change": {"actions": ["delete", "create"]}},
		{"address": "c", "mode": "managed", "change": {"actions": ["create"]}},
		{"address": "d", "mode": "managed", "change": {"actions": ["no-op"]}}
	]}`))
	if extra := batch.notIn(approved); strings.Join(extra, ",") != "b,c" {
		t.Errorf("notIn = %v", extra)
	}
}

func TestBatchArgs(t *testing.T) {
	r := &batchRun{tmp: "/t", args: []string{"-chdir=x", "apply", "-auto-approve", "-var=a=1", "-batch-size", "2", "--max-failures=1", "-parallelism=5", "-no-color"}}
	if got := strings.Join(r.planArgs([]string{"web1", "web2"}, "p"), " "); got != "-chdir=x plan -detailed-exitcode -out=p -limit=web1,web2 -var=a=1 -parallelism=5 -no-color" {
		t.Errorf("planArgs = %s", got)
	}
	if got := strings.Join(r.applyArgs("p"), " "); got != "-chdir=x apply -parallelism=5 -no-color p" {
		t.Errorf("applyArgs = %s", got)
	}
	r.args = append(r.args, "-limit", "web*")
	if got := strings.Join(r.planArgs(nil, "p"), " "); !strings.HasSuffix(got, "-limit web*") {
		t.Errorf("the approved plan should keep -limit: %s", got)
	}
	if got := strings.Join(r.planArgs([]string{"web1"}, "p"), " "); strings.Contains(got, "web*") || !strings.Contains(got, "-limit=web1") {
		t.Errorf("a batch's plan should limit to the batch alone: %s", got)
	}
	if !r.approved("") {
		t.Error("-auto-approve didn't approve")
	}
}

func TestBatchApproval(t *testing.T) {
	for in, want := range map[string]bool{"yes\n": true, "no\n": false, "": false} {
		var out strings.Builder
		r := &batchRun{args: []string{"apply"}, in: strings.NewReader(in), out: &out, errOut: &out}
		if got := r.approved(" in batches"); got != want || !strings.Contains(out.String(), "perform these actions in batches?") {
			t.Errorf("%q: approved = %v, said %q", in, got, out.String())
		}
	}
	var out strings.Builder
	r := &batchRun{args: []string{"apply", "-input=false"}, out: &out, errOut: &out}
	if r.approved("") || !strings.Contains(out.String(), "-input=false needs -auto-approve to apply.") {
		t.Errorf("-input=false: %q", out.String())
	}
}

func TestBatchesFor(t *testing.T) {
	two := []configs.Conn3xBatch{{Circuit: "web", Sizes: []configs.Conn3xBatchSize{{Size: 5}}, MaxFailures: 1}, {Circuit: "db", Sizes: []configs.Conn3xBatchSize{{Size: 1}}}}
	bs, err := batchesFor(two, "25%", "10%")
	quarter := []configs.Conn3xBatchSize{{Percent: 25}}
	if err != nil || !reflect.DeepEqual(bs, []configs.Conn3xBatch{{Circuit: "web", Sizes: quarter, FailedPercent: 10}, {Circuit: "db", Sizes: quarter, FailedPercent: 10}}) {
		t.Errorf("got %+v, %v", bs, err)
	}
	if bs, _ := batchesFor(two, "", ""); !reflect.DeepEqual(bs, two) {
		t.Errorf("no flags changed them: %+v", bs)
	}
	// A comma list gives each batch's size in turn.
	if bs, err := batchesFor(two, "1, 5,50%", ""); err != nil || !reflect.DeepEqual(bs[0].Sizes, []configs.Conn3xBatchSize{{Size: 1}, {Size: 5}, {Percent: 50}}) {
		t.Errorf("-batch-size=1,5,50%%: got %+v, %v", bs, err)
	}
	if _, err := batchesFor(two, "1,,5", ""); err == nil || !strings.Contains(err.Error(), "item 2") {
		t.Errorf("-batch-size=1,,5: got %v", err)
	}
	if _, err := batchesFor(two, "0", ""); err == nil {
		t.Error("-batch-size=0 should be refused")
	}
	if _, err := batchesFor(two, "", "-1"); err == nil {
		t.Error("-max-failures=-1 should be refused")
	}
}

func TestBatchOrder(t *testing.T) {
	// web's steps depend on db's through a cloud resource; cache depends on
	// nothing, and app on web.
	p, err := readBatchPlan([]byte(`{"configuration": {"root_module": {"resources": [
		{"address": "conn3x_command.app__a", "depends_on": ["conn3x_command.web__b"]},
		{"address": "conn3x_command.web__a", "expressions": {"command": {"references": ["aws_lb.x.dns_name", "aws_lb.x"]}}},
		{"address": "conn3x_command.web__b", "depends_on": ["conn3x_command.web__a"]},
		{"address": "aws_lb.x", "expressions": {"tags": {"references": ["conn3x_command.db__a[\"db1\"].id"]}}},
		{"address": "conn3x_command.db__a"},
		{"address": "conn3x_command.cache__a"}
	]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	var bs []configs.Conn3xBatch
	for _, c := range []string{"app", "web", "cache", "db"} {
		bs = append(bs, configs.Conn3xBatch{Circuit: c})
	}
	got, err := p.ordered(bs)
	var names []string
	for _, b := range got {
		names = append(names, b.Circuit)
	}
	if err != nil || strings.Join(names, ",") != "cache,db,web,app" {
		t.Errorf("ordered = %v, %v", names, err)
	}

	p.deps["conn3x_command.db__a"] = []string{"conn3x_command.app__a"}
	if _, err := p.ordered(bs); err == nil || !strings.Contains(err.Error(), `"app", "web", "db" depend on each other`) {
		t.Errorf("a cycle: %v", err)
	}
}

func TestNaturalCompare(t *testing.T) {
	got := []string{"web10", "web2", "db1", "web1", "web02x", "web"}
	slices.SortFunc(got, naturalCompare)
	if strings.Join(got, ",") != "db1,web,web1,web2,web02x,web10" {
		t.Errorf("got %v", got)
	}
}

// fakeBatchApply is an apply that exits 42, so a test can tell it ran,
// wrapped as conn3x wraps apply for batches and rescues.
func fakeBatchApply(edit func(*command.Command), args ...string) command.Command {
	var plan string
	cmd := command.Command{Name: "apply", CommandLine: arguments.CommandLine{View: &arguments.View{}, Operation: &arguments.Operation{}}}
	cmd.CommandLine.PositionalArg(&plan, "PLAN", true)
	cmd.Run = func(command.Meta) int { return 42 }
	if edit != nil {
		edit(&cmd)
	}
	withBatch(&cmd)
	cmd.CommandLine.ParseLegacy(args)
	return cmd
}

// What a batched apply can't do is refused before anything is planned, and
// an apply with nothing to batch runs as it would.
func TestBatchRefusals(t *testing.T) {
	var errOut bytes.Buffer
	old := stderr
	stderr = &errOut
	t.Cleanup(func() { stderr = old })
	circuit := func(attrs, blocks string) string {
		return "circuit \"web\" {\n  hosts = { web1 = \"203.0.113.11\" }\n" + attrs + "\n  step \"motd\" {\n    command {\n      command = \"true\"\n    }\n  }\n" + blocks + "\n}\n"
	}
	batched := circuit("  strategy = \"per_host\"\n  batch_size = 1", "")
	rescued := circuit("", "  rescue \"undo\" {\n    watches = [step.motd]\n    command {\n      command = \"undo\"\n    }\n  }")
	json := func(c *command.Command) { c.CommandLine.View.ViewType = arguments.ViewJSON }
	destroy := func(c *command.Command) { c.CommandLine.Operation.PlanMode = plans.DestroyMode }
	target := func(c *command.Command) {
		c.CommandLine.Operation.Targets = []addrs.Targetable{addrs.RootModuleInstance}
	}
	for name, tc := range map[string]struct {
		src  string
		edit func(*command.Command)
		args []string
		code int
		want string
	}{
		"nothing batched":                 {circuit("", ""), nil, nil, 42, ""},
		"-batch-size, nothing batched":    {circuit("", ""), nil, []string{"-batch-size=2"}, 1, "need a circuit with batch_size"},
		"a configuration that won't load": {"circuit \"web\" {", nil, nil, 42, ""},
		"a bad -batch-size":               {batched, nil, []string{"-batch-size=x"}, 1, "-batch-size:"},
		"a bad -max-failures":             {batched, nil, []string{"-max-failures=x"}, 1, "-max-failures:"},
		"a saved plan, split":             {batched, nil, []string{"-batch-size=2", "tfplan"}, 1, "a saved plan applies whole"},
		"a saved plan, whole":             {batched, nil, []string{"tfplan"}, 42, ""},
		"a destroy":                       {batched, destroy, nil, 1, "a destroy doesn't run in batches"},
		"-target":                         {batched, target, nil, 1, "a batched apply picks its own hosts"},
		"-json":                           {batched, json, nil, 1, "a batched apply has no -json output yet"},
		"rescues, -json":                  {rescued, json, nil, 1, "an apply with rescues has no -json output yet"},
		"rescues, destroyed":              {rescued, destroy, nil, 42, ""},
		"rescues, a saved plan":           {rescued, nil, []string{"tfplan"}, 42, "no rescue runs if a step fails"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if err := os.WriteFile("main.circuit.hcl", []byte(tc.src), 0o644); err != nil {
				t.Fatal(err)
			}
			errOut.Reset()
			cmd := fakeBatchApply(tc.edit, tc.args...)
			if code := cmd.Run(command.Meta{}); code != tc.code || !strings.Contains(errOut.String(), tc.want) {
				t.Errorf("exit %d, %q; want %d, %q", code, errOut.String(), tc.code, tc.want)
			}
		})
	}
	if err := batchRefuses([]string{"apply", "--json-into=x.json"}, nil, nil, nil, "a batched apply"); err == nil || !strings.Contains(err.Error(), "can't take -json-into yet") {
		t.Errorf("-json-into: %v", err)
	}
}
