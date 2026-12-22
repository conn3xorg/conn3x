// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package configs

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/tryfunc"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"

	"github.com/opentofu/opentofu/internal/configs/symlib"
	"github.com/opentofu/opentofu/internal/lang/marks"
)

func loadCircuitModule(t *testing.T, files map[string]string) (*Module, hcl.Diagnostics) {
	t.Helper()
	full := map[string]string{}
	for name, src := range files {
		full["mod/"+name] = src
	}
	mod, diags := testParser(full).LoadConfigDir("mod", nil)
	if mod != nil {
		diags = diags.Extend(mod.Finalize(symlib.EmptyTable, RootModuleCallForTesting()))
	}
	return mod, diags
}

const webCircuit = `
resource "terraform_data" "box" {
  input = "203.0.113.10"
}

circuit "web" {
  hosts = { web1 = terraform_data.box.output }
  ssh {
    user             = "root"
    private_key_file = "~/.ssh/id_ed25519"
  }

  step "motd" {
    file {
      path    = "/etc/motd"
      content = "hello ${each.key}\n"
    }
  }

  step "issue" {
    depends_on = [terraform_data.box]
    file {
      path    = "/etc/issue"
      content = conn3x_file.web__motd[each.key].sha256
    }
  }
}
`

func TestCircuitLowersToResources(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": webCircuit})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	motd, ok := mod.ManagedResources["conn3x_file.web__motd"]
	if !ok {
		t.Fatalf("no conn3x_file.web__motd; have %v", keys(mod.ManagedResources))
	}
	issue := mod.ManagedResources["conn3x_file.web__issue"]
	if issue == nil {
		t.Fatal("no conn3x_file.web__issue")
	}

	if motd.ForEach == nil || issue.ForEach == nil {
		t.Fatal("steps are not repeated over hosts")
	}
	if got := motd.Provider.String(); got != "terraform.io/builtin/conn3x" {
		t.Fatalf("provider = %s", got)
	}

	// The first step has no step dependencies; the second follows it and
	// keeps its own depends_on.
	if len(motd.DependsOn) != 0 {
		t.Fatalf("first step depends on %v", motd.DependsOn)
	}
	var deps []string
	for _, d := range issue.DependsOn {
		deps = append(deps, traversalString(d))
	}
	if strings.Join(deps, ",") != "terraform_data.box,conn3x_file.web__motd" {
		t.Fatalf("second step depends_on = %v", deps)
	}

	// The step body has the module arguments plus an ssh block whose host
	// comes from each.value.
	content, diags := motd.Config.Content(&hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{{Name: "path"}, {Name: "content"}},
		Blocks:     []hcl.BlockHeaderSchema{{Type: "ssh"}},
	})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	if len(content.Blocks) != 1 {
		t.Fatalf("got %d ssh blocks", len(content.Blocks))
	}
	ssh, diags := content.Blocks[0].Body.JustAttributes()
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	host, ok := ssh["host"]
	if !ok {
		t.Fatal("ssh block has no host")
	}
	// A host is an address, or an object with one and its own settings.
	ctx := func(v cty.Value) *hcl.EvalContext {
		return &hcl.EvalContext{
			Variables: map[string]cty.Value{"each": cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal("web1"), "value": v})},
			Functions: map[string]function.Function{"try": tryfunc.TryFunc},
		}
	}
	for v, want := range map[*cty.Value]string{
		ptr(cty.StringVal("203.0.113.10")): "203.0.113.10",
		ptr(cty.ObjectVal(map[string]cty.Value{"address": cty.StringVal("10.0.0.5"), "port": cty.NumberIntVal(2222)})): "10.0.0.5",
	} {
		got, diags := host.Expr.Value(ctx(*v))
		if diags.HasErrors() || got.AsString() != want {
			t.Errorf("host for %#v = %#v, %s; want %s", *v, got, diags, want)
		}
	}
	port, diags := ssh["port"].Expr.Value(ctx(cty.ObjectVal(map[string]cty.Value{"address": cty.StringVal("10.0.0.5"), "port": cty.NumberIntVal(2222)})))
	if diags.HasErrors() || !port.RawEquals(cty.NumberIntVal(2222)) {
		t.Errorf("a host's own port = %#v, %s; want 2222", port, diags)
	}
	if _, ok := ssh["user"]; !ok {
		t.Fatal("circuit ssh settings not copied to the step")
	}
}

func TestCircuitInTfFile(t *testing.T) {
	_, diags := loadCircuitModule(t, map[string]string{"main.tf": webCircuit})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
}

func TestCircuitErrors(t *testing.T) {
	for name, tc := range map[string]struct{ src, want string }{
		"missing hosts": {`circuit "a" {
  ssh {
    user = "root"
  }
  step "s" {
    file {
      path    = "/x"
      content = "x"
    }
  }
}`, "hosts"},
		"host in circuit ssh": {`circuit "a" {
  hosts = { h = "1.2.3.4" }
  ssh {
    user = "root"
    host = "1.2.3.4"
  }
  step "s" {
    file {
      path    = "/x"
      content = "x"
    }
  }
}`, "comes from hosts"},
		"unknown module": {`circuit "a" {
  hosts = { h = "1.2.3.4" }
  ssh {
    user = "root"
  }
  step "s" {
    packge {
      name = "nginx"
    }
  }
}`, `Unknown module "packge"`},
		"two modules": {`circuit "a" {
  hosts = { h = "1.2.3.4" }
  ssh {
    user = "root"
  }
  step "s" {
    file {
      path = "/x"
      content = "x"
    }
    file {
      path = "/y"
      content = "y"
    }
  }
}`, "exactly one module"},
		"two different modules": {`circuit "a" {
  hosts = { h = "1.2.3.4" }
  ssh {
    user = "root"
  }
  step "s" {
    package {
      name = "nginx"
    }
    service {
      name = "nginx"
    }
  }
}`, "exactly one module"},
		"unknown block": {`circuit "a" {
  hosts = { h = "1.2.3.4" }
  ssh {
    user = "root"
  }
  step "s" {
    package {
      name = "nginx"
    }
    retries {
      count = 3
    }
  }
}`, `a lifecycle block, not "retries"`},
		"duplicate step": {`circuit "a" {
  hosts = { h = "1.2.3.4" }
  ssh {
    user = "root"
  }
  step "s" {
    file {
      path    = "/x"
      content = "x"
    }
  }
  step "s" {
    file {
      path    = "/y"
      content = "y"
    }
  }
}`, "Duplicate step"},
		"duplicate circuit": {`circuit "a" {
  hosts = { h = "1.2.3.4" }
  ssh {
    user = "root"
  }
  step "s" {
    file {
      path    = "/x"
      content = "x"
    }
  }
}
circuit "a" {
  hosts = { h = "1.2.3.4" }
  ssh {
    user = "root"
  }
  step "t" {
    file {
      path    = "/x"
      content = "x"
    }
  }
}`, "Duplicate circuit"},
		"double underscore": {`circuit "a__b" {
  hosts = { h = "1.2.3.4" }
  ssh {
    user = "root"
  }
  step "s" {
    file {
      path    = "/x"
      content = "x"
    }
  }
}`, "Invalid circuit name"},
	} {
		t.Run(name, func(t *testing.T) {
			_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": tc.src})
			if !diags.HasErrors() {
				t.Fatal("no error")
			}
			if !strings.Contains(diags.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", diags.Error(), tc.want)
			}
		})
	}
}

func TestUnsupportedStepBlockPointsAtItsType(t *testing.T) {
	_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": `circuit "a" {
  hosts = { h = "1.2.3.4" }
  ssh {
    user = "root"
  }
  step "s" {
    package {
      name = "nginx"
    }
    retries {
      count = 3
    }
  }
}`})
	if len(diags) != 1 {
		t.Fatalf("want one diagnostic, got %d: %s", len(diags), diags.Error())
	}
	if rng := diags[0].Subject; rng == nil || rng.Start.Line != 10 || rng.Start.Column != 5 || rng.End.Column != 12 {
		t.Fatalf("subject %v should cover the retries keyword", rng)
	}
}

func TestDuplicateCircuitAcrossFiles(t *testing.T) {
	web := func(step string) string {
		src := `circuit "web" {
  hosts = { h = "1.2.3.4" }
  ssh {
    user = "root"
  }
`
		if step != "" {
			src += `  step "` + step + `" {
    file {
      path    = "/etc/` + step + `"
      content = "x"
    }
  }
`
		}
		return src + "}"
	}
	for name, tc := range map[string]struct {
		files         map[string]string
		first, second string
	}{
		"different steps": {map[string]string{"a.circuit.hcl": web("motd"), "b.circuit.hcl": web("issue")}, "a.circuit.hcl", "b.circuit.hcl"},
		"same steps":      {map[string]string{"a.circuit.hcl": web("motd"), "b.circuit.hcl": web("motd")}, "a.circuit.hcl", "b.circuit.hcl"},
		"tf and circuit":  {map[string]string{"main.tf": web("motd"), "web.circuit.hcl": web("issue")}, "main.tf", "web.circuit.hcl"},
		"second empty":    {map[string]string{"a.circuit.hcl": web("motd"), "b.circuit.hcl": web("")}, "a.circuit.hcl", "b.circuit.hcl"},
		"first empty":     {map[string]string{"a.circuit.hcl": web(""), "b.circuit.hcl": web("motd")}, "a.circuit.hcl", "b.circuit.hcl"},
	} {
		t.Run(name, func(t *testing.T) {
			_, diags := loadCircuitModule(t, tc.files)
			if len(diags) != 1 {
				t.Fatalf("want one diagnostic, got %d: %s", len(diags), diags.Error())
			}
			d := diags[0]
			if d.Summary != "Duplicate circuit" {
				t.Fatalf("summary %q, want Duplicate circuit", d.Summary)
			}
			if !strings.Contains(d.Detail, "already declared in mod/"+tc.first) {
				t.Fatalf("detail %q does not name %s", d.Detail, tc.first)
			}
			if d.Subject == nil || d.Subject.Filename != "mod/"+tc.second || d.Subject.Start.Line != 1 || d.Subject.Start.Column != 1 {
				t.Fatalf("subject %v should be the circuit header in %s", d.Subject, tc.second)
			}
		})
	}
}

func keys(m map[string]*Resource) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func traversalString(tr hcl.Traversal) string {
	var parts []string
	for _, step := range tr {
		switch s := step.(type) {
		case hcl.TraverseRoot:
			parts = append(parts, s.Name)
		case hcl.TraverseAttr:
			parts = append(parts, s.Name)
		}
	}
	return strings.Join(parts, ".")
}

func TestTemplateStepLowersToFile(t *testing.T) {
	src := `
circuit "web" {
  hosts = { web1 = "203.0.113.10" }
  ssh {
    user = "root"
  }
  step "nginx_conf" {
    template {
      source      = "${path.module}/nginx.conf.tftpl"
      destination = "/etc/nginx/nginx.conf"
      vars        = { server_name = each.key }
      mode        = "0640"
      validate    = "nginx -t -c %s"
      reload        = "systemctl reload nginx"
      confirm_after = "60s"
      backup        = true
      backup_keep   = 5
    }
  }
  step "motd" {
    template {
      source      = "motd.tftpl"
      destination = "/etc/motd"
    }
  }
}
`
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	r, ok := mod.ManagedResources["conn3x_file.web__nginx_conf"]
	if !ok {
		t.Fatalf("no conn3x_file.web__nginx_conf; have %v", keys(mod.ManagedResources))
	}
	content, diags := r.Config.Content(&hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{{Name: "path", Required: true}, {Name: "content", Required: true}, {Name: "mode"}, {Name: "validate"}, {Name: "reload"}, {Name: "confirm_after"}, {Name: "backup"}, {Name: "backup_keep"}},
		Blocks:     []hcl.BlockHeaderSchema{{Type: "ssh"}},
	})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	call, ok := content.Attributes["content"].Expr.(*hclsyntax.FunctionCallExpr)
	if !ok || call.Name != "templatefile" || len(call.Args) != 2 {
		t.Fatalf("content is %T, want templatefile(source, vars)", content.Attributes["content"].Expr)
	}
	if _, ok := content.Attributes["mode"]; !ok {
		t.Fatal("mode not carried over")
	}
	if _, ok := content.Attributes["validate"]; !ok {
		t.Fatal("validate not carried over")
	}
	for _, name := range []string{"reload", "confirm_after", "backup", "backup_keep"} {
		if _, ok := content.Attributes[name]; !ok {
			t.Fatalf("%s not carried over", name)
		}
	}

	motd := mod.ManagedResources["conn3x_file.web__motd"]
	mc, _ := motd.Config.Content(&hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{{Name: "path"}, {Name: "content"}},
		Blocks:     []hcl.BlockHeaderSchema{{Type: "ssh"}},
	})
	if call, ok := mc.Attributes["content"].Expr.(*hclsyntax.FunctionCallExpr); !ok || len(call.Args) != 2 {
		t.Fatal("template without vars should still pass an empty vars object")
	}
}

func TestTemplateStepErrors(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"missing source": {`destination = "/etc/x"`, `"source" is required`},
		"missing dest":   {`source = "x.tftpl"`, `"destination" is required`},
		"content set":    {"source = \"x\"\n      destination = \"/x\"\n      content = \"y\"", `Unsupported argument`},
	} {
		t.Run(name, func(t *testing.T) {
			src := "circuit \"a\" {\n  hosts = { h = \"1.2.3.4\" }\n  ssh {\n    user = \"root\"\n  }\n  step \"s\" {\n    template {\n      " + tc.body + "\n    }\n  }\n}\n"
			_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
			if !diags.HasErrors() || !strings.Contains(diags.Error(), tc.want) {
				t.Fatalf("diags = %v, want %q", diags.Error(), tc.want)
			}
		})
	}
}

const handlerCircuit = `
circuit "web" {
  hosts = { web1 = "203.0.113.10" }
  ssh {
    user = "root"
  }
  step "conf" {
    template {
      source      = "nginx.conf.tftpl"
      destination = "/etc/nginx/nginx.conf"
    }
    notify = [handler.restart_nginx]
  }
  step "site" {
    file {
      path    = "/srv/index.html"
      content = "hi"
    }
    notify = [handler.restart_nginx]
  }
  handler "restart_nginx" {
    service {
      name = "nginx"
    }
  }
}
`

func TestHandlerLowersToServiceAction(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": handlerCircuit})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	h, ok := mod.ManagedResources["conn3x_service_action.web__restart_nginx"]
	if !ok {
		t.Fatalf("no handler resource; have %v", keys(mod.ManagedResources))
	}
	if h.ForEach == nil {
		t.Fatal("handler not repeated over hosts")
	}
	content, diags := h.Config.Content(&hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{{Name: "name", Required: true}, {Name: "action"}, {Name: "triggers", Required: true}, {Name: "handler", Required: true}},
		Blocks:     []hcl.BlockHeaderSchema{{Type: "ssh"}},
	})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	// A new handler waits for a notifier to change (#1579).
	if v, _ := content.Attributes["handler"].Expr.Value(nil); !v.RawEquals(cty.StringVal("web__restart_nginx")) {
		t.Fatalf("handler = %#v", v)
	}
	var refs []string
	for _, tr := range content.Attributes["triggers"].Expr.Variables() {
		refs = append(refs, traversalString(tr))
	}
	got := strings.Join(refs, ",")
	for _, want := range []string{"conn3x_file.web__conf", "conn3x_file.web__site", "each"} {
		if !strings.Contains(got, want) {
			t.Fatalf("triggers reference %q, missing %q", got, want)
		}
	}
	if len(h.DependsOn) != 1 || traversalString(h.DependsOn[0]) != "conn3x_file.web__site" {
		t.Fatalf("handler should wait for the circuit's last step, depends_on = %v", h.DependsOn)
	}
	// notify is consumed by the lowering, not passed to the step's resource.
	conf := mod.ManagedResources["conn3x_file.web__conf"]
	if attrs, _ := conf.Config.JustAttributes(); attrs["notify"] != nil {
		t.Fatal("notify leaked into the step's resource")
	}
}

func TestHandlerErrors(t *testing.T) {
	for name, tc := range map[string]struct{ src, want string }{
		"unknown handler": {strings.Replace(handlerCircuit, "handler.restart_nginx]\n  }\n  step \"site\"", "handler.restart_apache]\n  }\n  step \"site\"", 1), `No handler "restart_apache"`},
		"bad reference":   {strings.Replace(handlerCircuit, "notify = [handler.restart_nginx]\n  }\n  step \"site\"", "notify = [step.site]\n  }\n  step \"site\"", 1), "handler.<name>"},
		"handler module":  {strings.Replace(handlerCircuit, "service {\n      name = \"nginx\"", "file {\n      name = \"nginx\"", 1), "service or command block"},
	} {
		t.Run(name, func(t *testing.T) {
			_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": tc.src})
			if !diags.HasErrors() || !strings.Contains(diags.Error(), tc.want) {
				t.Fatalf("diags = %v, want %q", diags.Error(), tc.want)
			}
		})
	}
}

// A handler with a command block lowers to conn3x_command_action, with the
// same triggers, ordering and retry as a service handler.
func TestCommandHandlerLowersToCommandAction(t *testing.T) {
	src := strings.Replace(handlerCircuit, "service {\n      name = \"nginx\"\n    }", "command {\n      command = \"exportfs -ra\"\n      user    = \"nfs\"\n    }\n    retry {\n      attempts = 3\n    }", 1)
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	if _, ok := mod.ManagedResources["conn3x_service_action.web__restart_nginx"]; ok {
		t.Fatal("a command handler also became a service action")
	}
	h, ok := mod.ManagedResources["conn3x_command_action.web__restart_nginx"]
	if !ok {
		t.Fatalf("no command action; have %v", keys(mod.ManagedResources))
	}
	content, diags := h.Config.Content(&hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{{Name: "command", Required: true}, {Name: "user", Required: true}, {Name: "triggers", Required: true}, {Name: "handler", Required: true}},
		Blocks:     []hcl.BlockHeaderSchema{{Type: "ssh"}},
	})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	if v, _ := content.Attributes["command"].Expr.Value(nil); !v.RawEquals(cty.StringVal("exportfs -ra")) {
		t.Fatalf("command = %#v", v)
	}
	var refs []string
	for _, tr := range content.Attributes["triggers"].Expr.Variables() {
		refs = append(refs, traversalString(tr))
	}
	for _, want := range []string{"conn3x_file.web__conf", "conn3x_file.web__site"} {
		if !strings.Contains(strings.Join(refs, ","), want) {
			t.Fatalf("triggers reference %v, missing %q", refs, want)
		}
	}
	if len(h.DependsOn) != 1 || traversalString(h.DependsOn[0]) != "conn3x_file.web__site" {
		t.Fatalf("handler should wait for the circuit's last step, depends_on = %v", h.DependsOn)
	}
	ssh, _ := content.Blocks[0].Body.JustAttributes()
	if v, _ := ssh["retry_attempts"].Expr.Value(nil); !v.RawEquals(cty.NumberIntVal(3)) {
		t.Fatalf("retry_attempts = %#v", v)
	}
}

// Handlers run in the order written: each waits for the handler before it,
// so a failed check stops the reload after it. Per host, a handler with
// when may have no instance on a host, so the next one also waits for the
// handler before that.
func TestHandlersRunInTheOrderWritten(t *testing.T) {
	for strategy, wantThird := range map[string]string{
		"":                      "conn3x_service_action.web__reload",
		`strategy = "per_host"`: "conn3x_command_action.web__check,conn3x_service_action.web__reload",
	} {
		src := strings.Replace(handlerCircuit, "notify = [handler.restart_nginx]\n  }\n  step \"site\"", "notify = [handler.check, handler.reload, handler.restart_nginx]\n  }\n  step \"site\"", 1)
		src = strings.Replace(src, "  ssh {\n", "  "+strategy+"\n  ssh {\n", 1)
		src = strings.Replace(src, `  handler "restart_nginx" {`, `  handler "check" {
    command {
      command = "nginx -t"
    }
  }
  handler "reload" {
    when = true
    service {
      name   = "nginx"
      action = "reload"
    }
  }
  handler "restart_nginx" {`, 1)
		mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
		if diags.HasErrors() {
			t.Fatal(diags.Error())
		}
		deps := func(addr string) string {
			var out []string
			for _, d := range mod.ManagedResources[addr].DependsOn {
				if s := traversalString(d); s != "conn3x_file.web__site" {
					out = append(out, s)
				}
			}
			return strings.Join(out, ",")
		}
		if got := deps("conn3x_command_action.web__check"); got != "" {
			t.Errorf("%q: the first handler waits for %s", strategy, got)
		}
		if got := deps("conn3x_service_action.web__reload"); got != "conn3x_command_action.web__check" {
			t.Errorf("%q: the second handler waits for %q", strategy, got)
		}
		if got := deps("conn3x_service_action.web__restart_nginx"); got != wantThird {
			t.Errorf("%q: the third handler waits for %q, want %q", strategy, got, wantThird)
		}
	}
}

func TestCommandHandlerErrors(t *testing.T) {
	svc := "service {\n      name = \"nginx\"\n    }"
	for name, tc := range map[string]struct{ block, want string }{
		"both":        {svc + "\n    command {\n      command = \"true\"\n    }", "not both"},
		"neither":     {"when = true", "service or command block"},
		"guard":       {"command {\n      command = \"true\"\n      creates = \"/x\"\n    }", `"creates" is not expected here`},
		"no command":  {"command {\n      user = \"nfs\"\n    }", `"command" is required`},
		"two retries": {"command {\n      command = \"true\"\n    }\n    retry { attempts = 2 }\n    retry { attempts = 3 }", "Duplicate retry block"},
	} {
		t.Run(name, func(t *testing.T) {
			_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": strings.Replace(handlerCircuit, svc, tc.block, 1)})
			if !diags.HasErrors() || !strings.Contains(diags.Error(), tc.want) {
				t.Fatalf("diags = %v, want %q", diags.Error(), tc.want)
			}
		})
	}
}

func TestUnusedHandlerIsAWarning(t *testing.T) {
	src := strings.ReplaceAll(handlerCircuit, "    notify = [handler.restart_nginx]\n", "")
	_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	found := false
	for _, d := range diags {
		if d.Severity == hcl.DiagWarning && strings.Contains(d.Summary, "Unused handler") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no unused-handler warning: %v", diags)
	}
}

func TestWarnsWhenAFileStepAndAnEditShareAPath(t *testing.T) {
	src := `
circuit "a" {
  hosts = { h = "1.2.3.4" }
  ssh {
    user = "root"
  }
  step "whole" {
    file {
      path    = "/etc/app.conf"
      content = "x = 1\n"
    }
  }
  step "part" {
    line {
      path = "/etc/app.conf"
      line = "y = 2"
    }
  }
}
`
	_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	for _, d := range diags {
		if d.Severity == hcl.DiagWarning && strings.Contains(d.Summary, "edited and written whole") {
			return
		}
	}
	t.Fatalf("no warning: %v", diags)
}

func ptr(v cty.Value) *cty.Value { return &v }

func TestTemplateWriteOnlyLowersToContentWO(t *testing.T) {
	src := `
circuit "db" {
  hosts = { db1 = "203.0.113.10" }
  ssh {
    user = "root"
  }
  step "secret" {
    template {
      source      = "pgpass.tftpl"
      destination = "/root/.pgpass"
      write_only  = true
    }
  }
  step "plain" {
    template {
      source      = "motd.tftpl"
      destination = "/etc/motd"
      write_only  = false
    }
  }
}
`
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	attrs := func(name string) hcl.Attributes {
		c, _, _ := mod.ManagedResources[name].Config.PartialContent(&hcl.BodySchema{
			Attributes: []hcl.AttributeSchema{{Name: "content"}, {Name: "content_wo"}, {Name: "write_only"}},
		})
		return c.Attributes
	}
	secret := attrs("conn3x_file.db__secret")
	if _, ok := secret["content_wo"]; !ok {
		t.Fatal("write_only = true should lower to content_wo")
	}
	if _, ok := secret["content"]; ok {
		t.Fatal("write_only = true must not also set content")
	}
	if _, ok := secret["write_only"]; ok {
		t.Fatal("write_only must not reach conn3x_file")
	}
	plain := attrs("conn3x_file.db__plain")
	if _, ok := plain["content"]; !ok {
		t.Fatal("write_only = false should lower to content")
	}
}

func TestTemplateWriteOnlyMustBeLiteral(t *testing.T) {
	src := `
variable "wo" {
  default = true
}
circuit "db" {
  hosts = { db1 = "203.0.113.10" }
  ssh {
    user = "root"
  }
  step "secret" {
    template {
      source      = "pgpass.tftpl"
      destination = "/root/.pgpass"
      write_only  = var.wo
    }
  }
}
`
	_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if !diags.HasErrors() || !strings.Contains(diags.Error(), "true or false") {
		t.Fatalf("want an error asking for true or false, got %v", diags)
	}
}

const loopingCircuit = `
circuit "app" {
  hosts = { a = "10.0.0.1", b = { address = "10.0.0.2", port = 2222 } }
  ssh {
    user = "root"
  }
  step "tools" {
    for_each = ["git", "jq"]
    package {
      name = item.value
    }
  }
  step "conf" {
    for_each = { motd = "hi", issue = "ho" }
    file {
      path    = "/etc/${item.key}"
      content = "${each.key}: ${item.value}"
    }
  }
  step "plain" {
    file {
      path    = "/etc/plain"
      content = each.key
    }
  }
}
`

func TestLoopingStepLowersToHostItemProduct(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": loopingCircuit})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	v, vDiags := mod.ManagedResources["conn3x_package.app__tools"].ForEach.Value(nil)
	if vDiags.HasErrors() {
		t.Fatal(vDiags.Error())
	}
	got := map[string]string{}
	for k, inst := range v.AsValueMap() {
		got[k] = inst.GetAttr("host_key").AsString() + "|" + inst.GetAttr("item_key").AsString() + "|" + inst.GetAttr("item").AsString()
	}
	want := map[string]string{"a/git": "a|git|git", "a/jq": "a|jq|jq", "b/git": "b|git|git", "b/jq": "b|jq|jq"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("for_each = %v, want %v", got, want)
	}
	if host := v.GetAttr("b/jq").GetAttr("host"); host.GetAttr("port").AsBigFloat().String() != "2222" {
		t.Fatalf("host object not carried: %#v", host)
	}
}

// An empty for_each is known and has no instances, as with OpenTofu's own
// for_each. Treating it as unknown failed the plan with "cannot be
// determined until apply".
func TestLoopingStepWithEmptyForEachHasNoInstances(t *testing.T) {
	for name, items := range map[string]string{"list": "[]", "map": "{}"} {
		t.Run(name, func(t *testing.T) {
			src := `circuit "app" {
  hosts = { a = "10.0.0.1" }
  ssh {
    user = "root"
  }
  step "tools" {
    for_each = ` + items + `
    package {
      name = item.value
    }
  }
}`
			mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
			if diags.HasErrors() {
				t.Fatal(diags.Error())
			}
			v, vDiags := mod.ManagedResources["conn3x_package.app__tools"].ForEach.Value(nil)
			if vDiags.HasErrors() {
				t.Fatal(vDiags.Error())
			}
			if !v.IsWhollyKnown() || v.LengthInt() != 0 {
				t.Fatalf("for_each = %#v, want a known, empty object", v)
			}
		})
	}
}

func TestLoopingStepRewritesReferences(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": loopingCircuit})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	r := mod.ManagedResources["conn3x_file.app__conf"]
	inst := cty.ObjectVal(map[string]cty.Value{
		"host_key": cty.StringVal("b"), "host": cty.ObjectVal(map[string]cty.Value{"address": cty.StringVal("10.0.0.2"), "port": cty.NumberIntVal(2222)}),
		"item_key": cty.StringVal("motd"), "item": cty.StringVal("hi"),
	})
	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{"each": cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal("b/motd"), "value": inst})},
		Functions: map[string]function.Function{"try": tryfunc.TryFunc},
	}
	attrs, _ := r.Config.JustAttributes()
	for name, want := range map[string]string{"path": "/etc/motd", "content": "b: hi"} {
		got, d := attrs[name].Expr.Value(ctx)
		if d.HasErrors() || got.AsString() != want {
			t.Errorf("%s = %#v (%v), want %q", name, got, d, want)
		}
	}
	ssh, _, _ := r.Config.PartialContent(&hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "ssh"}}})
	sshAttrs, _ := ssh.Blocks[0].Body.JustAttributes()
	for name, want := range map[string]string{"host": "10.0.0.2", "port": "2222"} {
		got, d := sshAttrs[name].Expr.Value(ctx)
		if d.HasErrors() {
			t.Fatalf("ssh %s: %v", name, d)
		}
		s := ""
		if got.Type() == cty.Number {
			s = got.AsBigFloat().String()
		} else {
			s = got.AsString()
		}
		if s != want {
			t.Errorf("ssh %s = %s, want %s", name, s, want)
		}
	}
}

func TestStepWithoutForEachUnchanged(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": loopingCircuit})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	if _, ok := mod.ManagedResources["conn3x_file.app__plain"].ForEach.(*hclsyntax.ObjectConsExpr); !ok {
		t.Fatalf("a step without for_each should keep hosts as its for_each, got %T", mod.ManagedResources["conn3x_file.app__plain"].ForEach)
	}
}

func TestItemOutsideLoopIsAnError(t *testing.T) {
	src := `
circuit "app" {
  hosts = { a = "10.0.0.1" }
  ssh {
    user = "root"
  }
  step "plain" {
    file {
      path    = "/etc/x"
      content = item.value
    }
  }
}
`
	_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if !diags.HasErrors() || !strings.Contains(diags.Error(), "for_each") {
		t.Fatalf("want an error pointing at for_each, got %v", diags)
	}
}

func TestHandlerTriggersFromLoopingStep(t *testing.T) {
	src := `
circuit "app" {
  hosts = { a = "10.0.0.1", b = "10.0.0.2" }
  ssh {
    user = "root"
  }
  step "conf" {
    for_each = ["one", "two"]
    file {
      path    = "/etc/${item.value}"
      content = "x"
    }
    notify = [handler.reload]
  }
  handler "reload" {
    service {
      name   = "nginx"
      action = "reload"
    }
  }
}
`
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	h := mod.ManagedResources["conn3x_service_action.app__reload"]
	attrs, _ := h.Config.JustAttributes()
	startswith := function.New(&function.Spec{
		Params: []function.Parameter{{Name: "s", Type: cty.String}, {Name: "p", Type: cty.String}},
		Type:   function.StaticReturnType(cty.Bool),
		Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
			return cty.BoolVal(strings.HasPrefix(args[0].AsString(), args[1].AsString())), nil
		},
	})
	inst := func(rev string) cty.Value {
		return cty.ObjectVal(map[string]cty.Value{"revision": cty.StringVal(rev), "sha256": cty.StringVal("same"), "on_remove": cty.StringVal("forget")})
	}
	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{
			"each": cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal("a")}),
			"conn3x_file": cty.ObjectVal(map[string]cty.Value{"app__conf": cty.ObjectVal(map[string]cty.Value{
				"a/one": inst("1"), "a/two": inst("2"), "b/one": inst("3"), "b/two": inst("4"),
			})}),
			// A step type with no on_remove only forgets on removal.
			"conn3x_command": cty.ObjectVal(map[string]cty.Value{"app__conf": cty.ObjectVal(map[string]cty.Value{
				"a/one": cty.ObjectVal(map[string]cty.Value{"revision": cty.StringVal("5")}),
			})}),
		},
		Functions: map[string]function.Function{"startswith": startswith, "try": tryfunc.TryFunc},
	}
	got, d := attrs["triggers"].Expr.Value(ctx)
	if d.HasErrors() {
		t.Fatal(d.Error())
	}
	watched := map[string]string{}
	for k, v := range got.GetAttr("conn3x_file.app__conf").AsValueMap() {
		watched[k] = v.GetAttr("revision").AsString() + "/" + v.GetAttr("on_remove").AsString()
	}
	// Handlers watch revisions, which change whenever Conn3x changes the
	// host, and on_remove, which says whether an instance's removal does.
	if fmt.Sprint(watched) != "map[a/one:1/forget a/two:2/forget]" {
		t.Fatalf("host a's handler watches %v, want host a's revisions", watched)
	}

	// The same expression over a step type that has no on_remove.
	cmd := &hclsyntax.ForExpr{}
	*cmd = *attrs["triggers"].Expr.(*hclsyntax.ObjectConsExpr).Items[0].ValueExpr.(*hclsyntax.ForExpr)
	cmd.CollExpr = &hclsyntax.ScopeTraversalExpr{Traversal: hcl.Traversal{hcl.TraverseRoot{Name: "conn3x_command"}, hcl.TraverseAttr{Name: "app__conf"}}}
	got, d = cmd.Value(ctx)
	if d.HasErrors() {
		t.Fatal(d.Error())
	}
	if v := got.GetAttr("a/one"); !v.GetAttr("on_remove").RawEquals(cty.StringVal("forget")) {
		t.Fatalf("a step type without on_remove records %#v, want forget", v)
	}
}

// The parser caches files, so the same circuit can be lowered twice; the
// second pass must not rewrite references again.
func TestLoopingStepLowersTwice(t *testing.T) {
	file, diags := hclsyntax.ParseConfig([]byte(loopingCircuit), "main.circuit.hcl", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	content, _ := file.Body.Content(&hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "circuit", LabelNames: []string{"name"}}}})
	var second []*Resource
	for range 2 {
		rs, _, d := decodeCircuitBlock(content.Blocks[0], map[string]hcl.Range{})
		if d.HasErrors() {
			t.Fatal(d.Error())
		}
		second = rs
	}
	for _, r := range second {
		if r.Name != "app__tools" {
			continue
		}
		attrs, _ := r.Config.JustAttributes()
		var parts []string
		for _, step := range attrs["name"].Expr.Variables()[0] {
			switch s := step.(type) {
			case hcl.TraverseRoot:
				parts = append(parts, s.Name)
			case hcl.TraverseAttr:
				parts = append(parts, s.Name)
			}
		}
		got := strings.Join(parts, ".")
		if got != "each.value.item" {
			t.Fatalf("after a second lowering, item.value became %s", got)
		}
	}
}

// In a looping step, each.key and each.value in the circuit's ssh block
// still mean the host, not the host/item instance.
func TestLoopingStepSSHMeansTheHost(t *testing.T) {
	src := `
circuit "app" {
  hosts = { a = "10.0.0.1" }
  ssh {
    user             = "u-${each.key}"
    known_hosts_file = "/kh/${try(each.value.address, each.value)}"
  }
  step "conf" {
    for_each = ["x"]
    file {
      path    = "/etc/${item.value}"
      content = "x"
    }
  }
}
`
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	r := mod.ManagedResources["conn3x_file.app__conf"]
	inst := cty.ObjectVal(map[string]cty.Value{
		"host_key": cty.StringVal("a"), "host": cty.StringVal("10.0.0.1"),
		"item_key": cty.StringVal("x"), "item": cty.StringVal("x"),
	})
	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{"each": cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal("a/x"), "value": inst})},
		Functions: map[string]function.Function{"try": tryfunc.TryFunc},
	}
	ssh, _, _ := r.Config.PartialContent(&hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "ssh"}}})
	sshAttrs, _ := ssh.Blocks[0].Body.JustAttributes()
	for name, want := range map[string]string{"user": "u-a", "known_hosts_file": "/kh/10.0.0.1"} {
		got, d := sshAttrs[name].Expr.Value(ctx)
		if d.HasErrors() || got.AsString() != want {
			t.Errorf("ssh %s = %#v (%v), want %q", name, got, d, want)
		}
	}
}

// A host object takes only the fields Conn3x reads; anything else, such as
// become, is an error rather than a setting that silently does nothing.
func TestHostObjectRejectsUnknownFields(t *testing.T) {
	src := `
circuit "app" {
  hosts = { a = "10.0.0.1", b = { address = "10.0.0.2", become = true } }
  ssh {
    user = "root"
  }
  step "one" {
    file {
      path    = "/etc/one"
      content = "x"
    }
  }
  step "two" {
    for_each = ["x"]
    file {
      path    = "/etc/${item.value}"
      content = "x"
    }
  }
}
`
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	_, d := mod.ManagedResources["conn3x_file.app__one"].ForEach.Value(nil)
	if !d.HasErrors() || !strings.Contains(d.Error(), `"become"`) || !strings.Contains(d.Error(), "address, user, port, private_key_file, host_key, jump_hosts, legacy_algorithms and container") {
		t.Fatalf("want an error naming become and the accepted fields, got %v", d)
	}
	if d[0].Subject == nil || d[0].Subject.Start.Line != 3 {
		t.Fatalf("error should point at hosts, got %v", d[0].Subject)
	}
	// Reported once per circuit, not once per step.
	if _, d := mod.ManagedResources["conn3x_file.app__two"].ForEach.Value(nil); d.HasErrors() {
		t.Fatalf("second step repeats the error: %v", d)
	}
}

// Fields that aren't ssh settings are the user's own data, read with
// each.value, and stay allowed.
func TestHostObjectKeepsCustomFields(t *testing.T) {
	src := `
circuit "app" {
  hosts = { a = { address = "10.0.0.1", role = "db" }, b = { address = "10.0.0.2", role = "web" } }
  ssh {
    user = "root"
  }
  step "one" {
    file {
      path    = "/etc/role"
      content = each.value.role
    }
  }
}
`
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	if _, d := mod.ManagedResources["conn3x_file.app__one"].ForEach.Value(nil); d.HasErrors() {
		t.Fatalf("a custom field was rejected: %v", d)
	}
}

// A for_each built from an ephemeral or sensitive value keeps its marks, so
// the for_each checks report it instead of the loop panicking on it.
func TestLoopingStepForEachKeepsMarks(t *testing.T) {
	hosts := hcl.StaticExpr(cty.ObjectVal(map[string]cty.Value{"a": cty.StringVal("10.0.0.1")}), hcl.Range{})
	for name, items := range map[string]cty.Value{
		"marked set":     cty.SetVal([]cty.Value{cty.StringVal("k")}).Mark(marks.Ephemeral),
		"marked element": cty.ListVal([]cty.Value{cty.StringVal("k").Mark(marks.Sensitive)}),
		"marked map":     cty.MapVal(map[string]cty.Value{"k": cty.StringVal("v")}).Mark(marks.Ephemeral),
	} {
		t.Run(name, func(t *testing.T) {
			p := &hostItemProduct{hosts: hosts, items: hcl.StaticExpr(items, hcl.Range{})}
			v, diags := p.Value(nil)
			if diags.HasErrors() {
				t.Fatal(diags.Error())
			}
			if !v.IsMarked() {
				t.Fatalf("for_each = %#v, want it marked", v)
			}
		})
	}
}

func TestHandlerSerialPassesThrough(t *testing.T) {
	src := strings.Replace(handlerCircuit, "      name = \"nginx\"\n", "      name   = \"nginx\"\n      serial = true\n", 1)
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	attrs, _ := mod.ManagedResources["conn3x_service_action.web__restart_nginx"].Config.JustAttributes()
	if _, ok := attrs["serial"]; !ok {
		t.Fatal("serial not passed to the service action")
	}
}

const eosCircuit = `
circuit "leafs" {
  hosts = { leaf1 = "10.0.0.1", leaf2 = "10.0.0.2" }
  ssh {
    user = "admin"
  }
  step "name" {
    eos_hostname {
      name = each.key
    }
  }
  step "vlans" {
    for_each = { users = 10 }
    eos_vlan {
      vlan_id = item.value
    }
  }
  step "commit" {
    eos_config {
      lines = ["ip routing"]
    }
  }
}
`

// A circuit with eos steps gets one commit per switch, after every step,
// watching the eos steps' revisions; one without gets none.
func TestEOSCircuitLowersOneCommit(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": eosCircuit})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	c, ok := mod.ManagedResources["conn3x_eos_commit.leafs__commit"]
	if !ok {
		t.Fatalf("no commit resource; have %v", keys(mod.ManagedResources))
	}
	if _, ok := mod.ManagedResources["conn3x_eos_config.leafs__commit"]; !ok {
		t.Fatal("a step named commit should still lower")
	}
	if c.ForEach == nil {
		t.Fatal("commit not repeated over hosts")
	}
	attrs, _ := c.Config.JustAttributes()
	var refs []string
	for _, tr := range attrs["triggers"].Expr.Variables() {
		refs = append(refs, traversalString(tr))
	}
	got := strings.Join(refs, ",")
	for _, want := range []string{"conn3x_eos_hostname.leafs__name", "conn3x_eos_vlan.leafs__vlans", "conn3x_eos_config.leafs__commit"} {
		if !strings.Contains(got, want) {
			t.Errorf("triggers reference %q, missing %q", got, want)
		}
	}
	if len(c.DependsOn) != 1 || traversalString(c.DependsOn[0]) != "conn3x_eos_config.leafs__commit" {
		t.Errorf("commit should wait for the circuit's last step, depends_on = %v", c.DependsOn)
	}
	// Every eos step, the commit and the removals say which circuit's they are.
	for _, addr := range []string{"conn3x_eos_commit.leafs__commit", "conn3x_eos_removals.leafs__removals", "conn3x_eos_hostname.leafs__name", "conn3x_eos_vlan.leafs__vlans", "conn3x_eos_config.leafs__commit"} {
		a, _ := mod.ManagedResources[addr].Config.JustAttributes()
		if v, _ := a["circuit"].Expr.Value(nil); !v.RawEquals(cty.StringVal("leafs")) {
			t.Errorf("%s: circuit = %#v", addr, v)
		}
	}
	var removalsRef []string
	for _, tr := range attrs["removals"].Expr.Variables() {
		removalsRef = append(removalsRef, traversalString(tr))
	}
	if strings.Join(removalsRef, ",") != "conn3x_eos_removals.leafs__removals,each.key" {
		t.Errorf("commit removals = %v, want the circuit's conn3x_eos_removals", removalsRef)
	}
	rm, ok := mod.ManagedResources["conn3x_eos_removals.leafs__removals"]
	if !ok || rm.ForEach == nil {
		t.Fatal("no conn3x_eos_removals repeated over hosts")
	}
	// Every eos step waits for it, so a destroy removes it after them all.
	for _, step := range []string{"conn3x_eos_hostname.leafs__name", "conn3x_eos_vlan.leafs__vlans", "conn3x_eos_config.leafs__commit"} {
		r := mod.ManagedResources[step]
		if !slices.ContainsFunc(r.DependsOn, func(tr hcl.Traversal) bool { return traversalString(tr) == "conn3x_eos_removals.leafs__removals" }) {
			t.Errorf("%s doesn't wait for the removals commit, depends_on = %v", step, r.DependsOn)
		}
	}

	plain, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": handlerCircuit})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	for addr := range plain.ManagedResources {
		if strings.HasPrefix(addr, "conn3x_eos_commit.") {
			t.Errorf("a circuit without eos steps got %s", addr)
		}
	}
}

// Junos steps get their own commit and removals, as eos steps do, and a
// circuit with both kinds gets one of each per kind.
func TestJunosCircuitLowersOneCommit(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": `
circuit "core" {
  hosts = { sw1 = "10.0.0.1" }
  ssh {
    user = "ops"
  }
  step "name" {
    junos_hostname {
      name = each.key
    }
  }
  step "vlan" {
    junos_vlan {
      name    = "users"
      vlan_id = 10
    }
  }
  step "leaf" {
    eos_hostname {
      name = "leaf1"
    }
  }
}
`})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	c, ok := mod.ManagedResources["conn3x_junos_commit.core__commit"]
	if !ok {
		t.Fatalf("no junos commit; have %v", keys(mod.ManagedResources))
	}
	attrs, _ := c.Config.JustAttributes()
	var refs []string
	for _, tr := range attrs["triggers"].Expr.Variables() {
		refs = append(refs, traversalString(tr))
	}
	got := strings.Join(refs, ",")
	if !strings.Contains(got, "conn3x_junos_hostname.core__name") || !strings.Contains(got, "conn3x_junos_vlan.core__vlan") || strings.Contains(got, "eos") {
		t.Errorf("junos commit triggers = %q, want the junos steps only", got)
	}
	for _, addr := range []string{"conn3x_junos_removals.core__removals", "conn3x_eos_commit.core__commit", "conn3x_eos_removals.core__removals"} {
		if _, ok := mod.ManagedResources[addr]; !ok {
			t.Errorf("missing %s", addr)
		}
	}
	for _, step := range []string{"conn3x_junos_hostname.core__name", "conn3x_junos_vlan.core__vlan"} {
		r := mod.ManagedResources[step]
		a, _ := r.Config.JustAttributes()
		if v, _ := a["circuit"].Expr.Value(nil); !v.RawEquals(cty.StringVal("core")) {
			t.Errorf("%s: circuit = %#v", step, v)
		}
		if !slices.ContainsFunc(r.DependsOn, func(tr hcl.Traversal) bool { return traversalString(tr) == "conn3x_junos_removals.core__removals" }) {
			t.Errorf("%s doesn't wait for the junos removals, depends_on = %v", step, r.DependsOn)
		}
	}
}

// A windows_reboot step watches the revisions of every step before it in
// its circuit, so it can check for a reboot one of them leaves pending. A
// reboot that comes first has nothing to watch.
func TestWindowsRebootWatchesEarlierSteps(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": `
circuit "win" {
  hosts = { w1 = "203.0.113.10" }
  ssh {
    user = "azadmin"
  }

  step "first" {
    windows_reboot {
      only_if_pending = true
    }
  }

  step "join" {
    windows_feature {
      name = "Web-Server"
    }
  }

  step "dir" {
    windows_directory {
      path = "C:/app"
    }
  }

  step "after" {
    windows_reboot {
      only_if_pending = true
    }
  }
}
`})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	if _, ok := mod.ManagedResources["conn3x_windows_reboot.win__first"].Config.(*hclsyntax.Body).Attributes["earlier_revisions"]; ok {
		t.Error("the first step watches earlier steps")
	}
	a, ok := mod.ManagedResources["conn3x_windows_reboot.win__after"].Config.(*hclsyntax.Body).Attributes["earlier_revisions"]
	if !ok {
		t.Fatal("the reboot after two steps watches nothing")
	}
	var refs []string
	for _, tr := range a.Expr.Variables() {
		if tr.RootName() != "each" {
			refs = append(refs, tr.RootName()+"."+tr[1].(hcl.TraverseAttr).Name)
		}
	}
	if got := strings.Join(refs, " "); got != "conn3x_windows_reboot.win__first conn3x_windows_feature.win__join conn3x_windows_directory.win__dir" {
		t.Errorf("watches %s", got)
	}
}

// An exclusive authorized_key step can't share its user with another
// authorized_key step in the circuit, or repeat: they'd take each other's
// keys away. A computed user isn't checked.
func TestExclusiveAuthorizedKeyClash(t *testing.T) {
	step := func(name, user, extra string) string {
		return "step \"" + name + "\" {\n" + extra + "    authorized_key {\n      user = " + user + "\n      key  = \"ssh-ed25519 AAAA\"\n      exclusive = true\n    }\n  }\n"
	}
	plain := "step \"extra\" {\n    authorized_key {\n      user = \"deploy\"\n      key  = \"ssh-ed25519 BBBB\"\n    }\n  }\n"
	for want, steps := range map[string]string{
		"also adds a key for deploy": step("keys", `"deploy"`, "") + plain,
		"repeats with for_each":      step("keys", `"deploy"`, "    for_each = [\"a\", \"b\"]\n"),
		"":                           step("keys", `"deploy"`, "") + strings.Replace(plain, `"deploy"`, `"ops"`, 1),
	} {
		src := "circuit \"web\" {\n  hosts = { web1 = \"203.0.113.10\" }\n  ssh {\n    user = \"root\"\n  }\n  " + steps + "}\n"
		_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
		switch {
		case want == "" && diags.HasErrors():
			t.Errorf("different users: %s", diags.Error())
		case want != "" && (!diags.HasErrors() || !strings.Contains(diags.Error(), want)):
			t.Errorf("%s: %v", want, diags)
		}
	}
	// A user from a variable can't be compared before planning, so it passes.
	src := "variable \"who\" {\n  default = \"deploy\"\n}\ncircuit \"web\" {\n  hosts = { web1 = \"203.0.113.10\" }\n  ssh {\n    user = \"root\"\n  }\n  " + step("keys", "var.who", "") + plain + "}\n"
	if _, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src}); diags.HasErrors() {
		t.Errorf("a computed user was compared: %s", diags.Error())
	}
}

// Two crontab steps for one user would each remove the other's jobs, and so
// would one crontab step repeated with for_each.
func TestCrontabClash(t *testing.T) {
	step := func(name, user, extra string) string {
		return "step \"" + name + "\" {\n" + extra + "    crontab {\n      user = " + user + "\n      job {\n        name = \"a\"\n        schedule = \"@daily\"\n        command = \"true\"\n      }\n    }\n  }\n"
	}
	for want, steps := range map[string]string{
		"Two crontab steps for one user": step("one", `"deploy"`, "") + step("two", `"deploy"`, ""),
		"can't repeat":                   step("one", `"deploy"`, "    for_each = [\"a\", \"b\"]\n"),
		"":                               step("one", `"deploy"`, "") + step("two", `"ops"`, ""),
	} {
		src := "circuit \"web\" {\n  hosts = { web1 = \"203.0.113.10\" }\n  ssh {\n    user = \"root\"\n  }\n  " + steps + "}\n"
		_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
		switch {
		case want == "" && diags.HasErrors():
			t.Errorf("different users: %s", diags.Error())
		case want != "" && (!diags.HasErrors() || !strings.Contains(diags.Error(), want)):
			t.Errorf("%s: %v", want, diags)
		}
	}
}

// device_backup_dir reaches each device kind's commit, and only those.
func TestCircuitDeviceBackupDir(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": `
circuit "core" {
  hosts             = { sw1 = "10.0.0.1" }
  device_backup_dir = "${path.module}/backups"
  ssh {
    user = "ops"
  }
  step "name" {
    junos_hostname {
      name = each.key
    }
  }
  step "leaf" {
    eos_hostname {
      name = "leaf1"
    }
  }
}
`})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	for _, addr := range []string{"conn3x_junos_commit.core__commit", "conn3x_eos_commit.core__commit"} {
		attrs, _ := mod.ManagedResources[addr].Config.JustAttributes()
		if _, ok := attrs["backup_dir"]; !ok {
			t.Errorf("%s has no backup_dir", addr)
		}
	}
	attrs, _ := mod.ManagedResources["conn3x_junos_hostname.core__name"].Config.JustAttributes()
	if _, ok := attrs["backup_dir"]; ok {
		t.Error("a step got backup_dir")
	}
}

func TestScriptStepLowersToScript(t *testing.T) {
	src := `
circuit "app" {
  hosts = { app1 = "203.0.113.10" }
  ssh {
    user = "root"
  }
  step "env" {
    script {
      source      = "${path.module}/modules/kv.py"
      interpreter = ["python3"]
      args        = { key = "MODE", value = each.key }
      args_wo     = { token = "t" }
      on_remove   = "delete"
    }
  }
}
`
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	r, ok := mod.ManagedResources["conn3x_script.app__env"]
	if !ok {
		t.Fatalf("no conn3x_script.app__env; have %v", keys(mod.ManagedResources))
	}
	content, diags := r.Config.Content(&hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{{Name: "program", Required: true}, {Name: "interpreter"}, {Name: "args"}, {Name: "args_wo"}, {Name: "on_remove"}},
		Blocks:     []hcl.BlockHeaderSchema{{Type: "ssh"}},
	})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	for name, fn := range map[string]string{"program": "file", "args": "jsonencode", "args_wo": "jsonencode"} {
		call, ok := content.Attributes[name].Expr.(*hclsyntax.FunctionCallExpr)
		if !ok || call.Name != fn || len(call.Args) != 1 {
			t.Errorf("%s is %T, want %s(...)", name, content.Attributes[name].Expr, fn)
		}
	}
	for _, name := range []string{"interpreter", "on_remove"} {
		if _, ok := content.Attributes[name]; !ok {
			t.Errorf("%s not carried over", name)
		}
	}

	_, diags = loadCircuitModule(t, map[string]string{"main.circuit.hcl": `
circuit "app" {
  hosts = { app1 = "203.0.113.10" }
  ssh {
    user = "root"
  }
  step "env" {
    script {
      args = {}
    }
  }
}
`})
	if !diags.HasErrors() || !strings.Contains(diags.Error(), "source") {
		t.Errorf("a script without source: %v", diags)
	}
}

// A service_action step restarts a unit where it's written, rather than
// after the circuit's steps as a handler does (#1218).
const serviceActionStepCircuit = `
circuit "db" {
  hosts = { db1 = "192.0.2.10" }
  ssh {
    user = "root"
  }
  step "conf" {
    file {
      path    = "/etc/mysql/conf.d/conn3x.cnf"
      content = "[mysqld]"
    }
  }
  step "restart" {
    service_action {
      name     = "mysql"
      triggers = { conf = conn3x_file.db__conf[each.key].revision }
    }
  }
  step "after" {
    file {
      path    = "/tmp/after"
      content = "x"
    }
  }
}
`

func TestServiceActionStep(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": serviceActionStepCircuit})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	if _, ok := mod.ManagedResources["conn3x_service_action.db__restart"]; !ok {
		t.Fatalf("no service_action step; have %v", keys(mod.ManagedResources))
	}
	// The step after it waits for it, as it would for any step.
	after := mod.ManagedResources["conn3x_file.db__after"]
	found := false
	for _, d := range after.DependsOn {
		found = found || strings.Contains(fmt.Sprint(d), "db__restart")
	}
	if !found {
		t.Errorf("the step after doesn't depend on the restart: %v", after.DependsOn)
	}
}

// A command handler lowers to another type, so it can share a
// service_action step's name.
func TestServiceActionStepAndCommandHandlerShareAName(t *testing.T) {
	src := strings.Replace(serviceActionStepCircuit, `content = "[mysqld]"
    }`, `content = "[mysqld]"
    }
    notify = [handler.restart]`, 1)
	src = strings.Replace(src, "\n}\n", "\n  handler \"restart\" {\n    command {\n      command = \"true\"\n    }\n  }\n}\n", 1)
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	if _, ok := mod.ManagedResources["conn3x_command_action.db__restart"]; !ok {
		t.Fatalf("no command action; have %v", keys(mod.ManagedResources))
	}
}

func TestServiceActionStepAndHandlerCantShareAName(t *testing.T) {
	src := strings.Replace(serviceActionStepCircuit, `content = "[mysqld]"
    }`, `content = "[mysqld]"
    }
    notify = [handler.restart]`, 1)
	src = strings.Replace(src, "\n}\n", "\n  handler \"restart\" {\n    service {\n      name = \"mysql\"\n    }\n  }\n}\n", 1)
	_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if !diags.HasErrors() || !strings.Contains(diags.Error(), "Handler and step share a name") {
		t.Fatalf("want the clash refused, got %v", diags)
	}
}
