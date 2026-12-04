// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs"
)

func TestLoadTask(t *testing.T) {
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "t.task.hcl")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := loadTask(filepath.Join(t.TempDir(), "missing.task.hcl")); !errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), "<nil>") {
		t.Errorf("missing task file: err = %v, want fs.ErrNotExist and no <nil>", err)
	}
	task, err := loadTask(write(`task "deploy" {
  description = "Ships it."
  param "version" {}
  param "port" { default = 8080 }
  step "pkg" {
    package { name = "app-${param.version}" }
  }
  step "svc" {
    service {
      name  = upper(host.name)
      state = "started"
    }
  }
  step "cron" {
    crontab {
      user = "root"
      job {
        name     = "backup"
        schedule = "@daily"
        command  = "backup ${param.version}"
      }
    }
  }
}`))
	if err != nil {
		t.Fatal(err)
	}
	if task.name != "deploy" || len(task.steps) != 3 || task.steps[0].module != "package" || task.steps[1].typ != "conn3x_service" {
		t.Fatalf("task = %+v", task)
	}
	params, err := paramValues("task deploy", task.params, map[string]cty.Value{"version": cty.StringVal("1.2")})
	if err != nil {
		t.Fatal(err)
	}
	if !params.GetAttr("port").RawEquals(cty.NumberIntVal(8080)) {
		t.Errorf("port default = %#v", params.GetAttr("port"))
	}
	host := cty.ObjectVal(map[string]cty.Value{"name": cty.StringVal("web1"), "vars": cty.MapValEmpty(cty.String)})
	args, err := task.steps[0].args(context.Background(), params, host)
	if err != nil || args["name"].AsString() != "app-1.2" {
		t.Errorf("pkg args = %v, %v", args, err)
	}
	args, err = task.steps[1].args(context.Background(), params, host)
	if err != nil || args["name"].AsString() != "WEB1" {
		t.Errorf("svc args = %v, %v", args, err)
	}
	args, err = task.steps[2].args(context.Background(), params, host)
	if err != nil || args["job"].LengthInt() != 1 || args["job"].Index(cty.NumberIntVal(0)).GetAttr("command").AsString() != "backup 1.2" {
		t.Errorf("cron args = %v, %v", args, err)
	}
	bad, err := loadTask(write("task \"a\" {\n  step \"x\" {\n    file {\n      path = \"/x\"\n      id   = \"y\"\n    }\n  }\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.steps[0].args(context.Background(), params, host); err == nil || !strings.Contains(err.Error(), `no argument "id"`) {
		t.Errorf("a computed argument: %v", err)
	}
	// Every problem in a step is shown, not the first and a count of the rest.
	bad, err = loadTask(write("task \"a\" {\n  step \"pkg\" {\n    package {\n      nam = \"x\"\n    }\n  }\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = bad.steps[0].args(context.Background(), params, host)
	if err == nil || !strings.Contains(err.Error(), `"name" is required`) || !strings.Contains(err.Error(), `Did you mean "name"`) || strings.Contains(err.Error(), "other diagnostic") {
		t.Errorf("a step with two problems: %v", err)
	}
	bad, err = loadTask(write("task \"a\" {\n  step \"x\" {\n    file {\n      path = \"/x\"\n      ssh {\n        host = \"h\"\n      }\n    }\n  }\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.steps[0].args(context.Background(), params, host); err == nil || !strings.Contains(err.Error(), "ssh") {
		t.Errorf("an ssh block in a step: %v", err)
	}
	if _, err := paramValues("task deploy", task.params, nil); err == nil || !strings.Contains(err.Error(), "needs param version") {
		t.Errorf("missing param: %v", err)
	}
	// A misspelt param is named first, with the declared one it's closest to;
	// an unknown one with nothing close lists the declared params.
	if _, err := paramValues("task deploy", task.params, map[string]cty.Value{"versoin": cty.StringVal("1.2")}); err == nil || err.Error() != `task deploy has no param "versoin"; did you mean "version"?` {
		t.Errorf("misspelt param: %v", err)
	}
	if _, err := paramValues("task deploy", task.params, map[string]cty.Value{"version": cty.StringVal("1.2"), "zzz": cty.StringVal("1")}); err == nil || err.Error() != `task deploy has no param "zzz"; it takes port or version` {
		t.Errorf("unknown param: %v", err)
	}

	cmd := func(name string) string {
		return "  step \"" + name + "\" {\n    command {\n      command = \"true\"\n    }\n  }\n"
	}
	for body, want := range map[string]string{
		"task \"a\" {\n}\n":                      "has no steps",
		"task \"a\" {\n  step \"x\" {\n  }\n}\n": "holds one module block",
		"task \"a\" {\n  step \"x\" {\n    eos_vlan {\n      vlan_id = 1\n    }\n  }\n}\n": "only runs in a circuit",
		"task \"a\" {\n" + cmd("x") + cmd("x") + "}\n":                                     "two steps named x",
		"task \"a\" {\n" + cmd("x") + "}\ntask \"b\" {\n" + cmd("x") + "}\n":               "one task block",
		"task \"a\" {\n":     "Unclosed configuration block",
		"colour = \"red\"\n": "Unsupported argument",
		"task \"a\" {\n  colour = \"red\"\n" + cmd("x") + "}\n":                             "Unsupported argument",
		"task \"a\" {\n  param \"p\" {\n    default = nope.x\n  }\n" + cmd("x") + "}\n":     "Variables not allowed",
		"task \"a\" {\n  step \"pkg\" {\n    apt {\n      name = \"htop\"\n    }\n  }\n}\n": `step pkg: "apt" is Ansible's name; in a task, it's a package block, with its own arguments`,
	} {
		if _, err := loadTask(write(body)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", body, err, want)
		}
	}
	// Junos and VyOS steps commit on their own outside a circuit.
	for _, mod := range []string{"junos_vlan", "vyos_hostname"} {
		if _, err := loadTask(write("task \"a\" {\n  step \"x\" {\n    " + mod + " {\n    }\n  }\n}\n")); err != nil {
			t.Errorf("%s: %v", mod, err)
		}
	}
}

// Each Ansible name a task file may use points at a Conn3x step module,
// and none is a Conn3x module itself, or its hint would never show.
func TestTaskAnsibleModules(t *testing.T) {
	modules := configs.Conn3xStepModules()
	for name, conn3x := range taskAnsibleModules {
		if _, ok := modules[name]; ok {
			t.Errorf("%q is a Conn3x module, so its hint would never show", name)
		}
		if _, ok := modules[conn3x]; !ok {
			t.Errorf("%q points at %q, which isn't a module", name, conn3x)
		}
	}
}
