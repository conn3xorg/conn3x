// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package configs

import (
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

// flushCircuit notifies a command check and a restart, flushes, then
// notifies the restart again.
const flushCircuit = `
circuit "web" {
  hosts = { web1 = "203.0.113.10" }
  ssh {
    user = "root"
  }
  step "conf" {
    file {
      path    = "/etc/nginx/nginx.conf"
      content = "x"
    }
    notify = [handler.restart_nginx, handler.check]
  }
  flush "ready" {}
  step "site" {
    file {
      path    = "/srv/index.html"
      content = "hi"
    }
    notify = [handler.restart_nginx]
  }
  handler "check" {
    command {
      command = "nginx -t"
    }
  }
  handler "restart_nginx" {
    service {
      name = "nginx"
    }
  }
}
`

// resourceRefs lists what an attribute of r references.
func resourceRefs(t *testing.T, r *Resource, attr string) string {
	t.Helper()
	attrs := r.Config.(*hclsyntax.Body).Attributes
	var refs []string
	for _, tr := range attrs[attr].Expr.Variables() {
		refs = append(refs, traversalString(tr))
	}
	return strings.Join(refs, ",")
}

// A flush runs each handler notified above it there, in the order the
// handlers are written; the steps below wait for it, and a notify below
// runs the handler again at the end.
func TestFlushRunsHandlersWhereWritten(t *testing.T) {
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": flushCircuit})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	check := mod.ManagedResources["conn3x_command_action.web__check__ready"]
	restart := mod.ManagedResources["conn3x_service_action.web__restart_nginx__ready"]
	end := mod.ManagedResources["conn3x_service_action.web__restart_nginx"]
	if check == nil || restart == nil || end == nil {
		t.Fatalf("missing a run; have %v", keys(mod.ManagedResources))
	}
	if _, ok := mod.ManagedResources["conn3x_command_action.web__check"]; ok {
		t.Error("check runs at the end too, though nothing below the flush notifies it")
	}
	if got := strings.Join(dependsOn(check), ","); got != "conn3x_file.web__conf" {
		t.Errorf("check waits for %q", got)
	}
	if got := strings.Join(dependsOn(restart), ","); got != "conn3x_command_action.web__check__ready" {
		t.Errorf("the flush's restart waits for %q, want the check before it", got)
	}
	if got := strings.Join(dependsOn(mod.ManagedResources["conn3x_file.web__site"]), ","); got != "conn3x_service_action.web__restart_nginx__ready" {
		t.Errorf("the step below the flush waits for %q", got)
	}
	if got := resourceRefs(t, restart, "triggers"); !strings.Contains(got, "conn3x_file.web__conf") || strings.Contains(got, "web__site") {
		t.Errorf("the flush's restart watches %q, want conf alone", got)
	}
	if got := resourceRefs(t, end, "triggers"); !strings.Contains(got, "conn3x_file.web__site") || strings.Contains(got, "web__conf") {
		t.Errorf("the end's restart watches %q, want site alone", got)
	}
	// Triggers are keyed by the notifier's address, so a notifier that
	// moves to a flush leaves the others' keys as they were.
	for r, want := range map[*Resource]string{restart: "conn3x_file.web__conf", end: "conn3x_file.web__site"} {
		items := r.Config.(*hclsyntax.Body).Attributes["triggers"].Expr.(*hclsyntax.ObjectConsExpr).Items
		if k, _ := items[0].KeyExpr.Value(nil); len(items) != 1 || !k.RawEquals(cty.StringVal(want)) {
			t.Errorf("%s: triggers keyed %#v, want %q", r.Name, k, want)
		}
	}
	// Each run has a name of its own, for its hold-back on create.
	for r, want := range map[*Resource]string{restart: "web__restart_nginx@ready", end: "web__restart_nginx", check: "web__check@ready"} {
		if v, _ := r.Config.(*hclsyntax.Body).Attributes["handler"].Expr.Value(nil); !v.RawEquals(cty.StringVal(want)) {
			t.Errorf("%s: handler = %#v, want %q", r.Name, v, want)
		}
	}
	for _, d := range diags {
		if strings.Contains(d.Summary, "Unused handler") {
			t.Errorf("a flushed handler is reported unused: %s", d.Detail)
		}
	}
}

// With when, a flush runs on the hosts where it holds; elsewhere, the
// steps above still count for the handler's next run.
func TestFlushWhenCarriesNotifications(t *testing.T) {
	src := strings.Replace(flushCircuit, `flush "ready" {}`, `flush "ready" {
    when = each.key == "web1"
  }`, 1)
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	restart := mod.ManagedResources["conn3x_service_action.web__restart_nginx__ready"]
	if _, ok := restart.ForEach.(*whenFilter); !ok {
		t.Errorf("the flush's run has for_each %T, want its when", restart.ForEach)
	}
	end := mod.ManagedResources["conn3x_service_action.web__restart_nginx"]
	if got := resourceRefs(t, end, "triggers"); !strings.Contains(got, "web__conf") || !strings.Contains(got, "web__site") {
		t.Errorf("the end's restart watches %q, want conf and site", got)
	}
	var exprs []hclsyntax.Expression
	for _, it := range end.Config.(*hclsyntax.Body).Attributes["triggers"].Expr.(*hclsyntax.ObjectConsExpr).Items {
		exprs = append(exprs, it.ValueExpr)
	}
	if _, ok := exprs[0].(*hclsyntax.ConditionalExpr); !ok {
		t.Errorf("conf counts at the end on every host: %T", exprs[0])
	}
	if _, ok := exprs[1].(*hclsyntax.ConditionalExpr); ok {
		t.Error("site, below the flush, counts only where the flush's when is false")
	}
	// Notified only above the flush, the check still runs at the end
	// where the flush's when was false.
	if _, ok := mod.ManagedResources["conn3x_command_action.web__check"]; !ok {
		t.Errorf("no end run for check; have %v", keys(mod.ManagedResources))
	}
	cond := exprs[0].(*hclsyntax.ConditionalExpr)
	for host, want := range map[string]bool{"web1": true, "web2": false} {
		ctx := &hcl.EvalContext{Variables: map[string]cty.Value{"each": cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal(host)})}}
		if v, d := cond.Condition.Value(ctx); d.HasErrors() || !v.RawEquals(cty.BoolVal(want)) {
			t.Errorf("%s: flush ran = %#v %v", host, v, d)
		}
	}
}

func TestFlushErrors(t *testing.T) {
	for name, tc := range map[string]struct{ flush, want string }{
		"duplicate": {"flush \"ready\" {}\n  flush \"ready\" {}", "Duplicate flush"},
		"bad name":  {`flush "a__b" {}`, "Invalid flush name"},
		"argument":  {"flush \"ready\" {\n    handlers = [handler.check]\n  }", `"handlers" is not expected here`},
		"item":      {"flush \"ready\" {\n    when = item.value\n  }", "item outside a looping step"},
	} {
		t.Run(name, func(t *testing.T) {
			_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": strings.Replace(flushCircuit, `flush "ready" {}`, tc.flush, 1)})
			if !diags.HasErrors() || !strings.Contains(diags.Error(), tc.want) {
				t.Fatalf("diags = %v, want %q", diags.Error(), tc.want)
			}
		})
	}
}

// A handler's error shows once, though the flush and the end both lower it.
func TestFlushHandlerErrorOnce(t *testing.T) {
	src := strings.Replace(flushCircuit, "service {\n      name = \"nginx\"\n    }", "service {\n      nam = \"nginx\"\n    }", 1)
	_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if n := strings.Count(diags.Error(), "nam"); !diags.HasErrors() || n == 0 {
		t.Fatalf("diags = %v", diags.Error())
	}
	errs := 0
	for _, d := range diags {
		if d.Severity == hcl.DiagError && strings.Contains(d.Summary, "Unsupported argument") {
			errs++
		}
	}
	if errs != 1 {
		t.Fatalf("%d errors, want 1: %v", errs, diags.Error())
	}
}

// Per host, a flushed handler with when may have no instance on a host,
// so the step below also waits for the steps above.
func TestFlushPerHostChain(t *testing.T) {
	src := strings.Replace(flushCircuit, "  ssh {\n", "  strategy = \"per_host\"\n  ssh {\n", 1)
	src = strings.Replace(src, `flush "ready" {}`, "flush \"ready\" {\n    when = true\n  }", 1)
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	got := strings.Join(dependsOn(mod.ManagedResources["conn3x_file.web__site"]), ",")
	for _, want := range []string{"conn3x_file.web__conf", "conn3x_command_action.web__check__ready", "conn3x_service_action.web__restart_nginx__ready"} {
		if !strings.Contains(got, want) {
			t.Errorf("site waits for %q, missing %s", got, want)
		}
	}
}

// A probe below a flush reads the host as the flush left it: it waits for
// the flush's handler actions as well as the steps above it, and the step
// after it waits for it (#2089).
func TestProbeAfterFlush(t *testing.T) {
	src := strings.Replace(flushCircuit, `flush "ready" {}`, `flush "ready" {}
  probe "up" {
    command = "systemctl is-active nginx"
  }`, 1)
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	up := mod.DataResources["data.conn3x_command.web__up"]
	if up == nil {
		t.Fatalf("probes lowered to %v", mod.DataResources)
	}
	got := strings.Join(dependsOn(up), ",")
	if want := "conn3x_file.web__conf,conn3x_command_action.web__check__ready,conn3x_service_action.web__restart_nginx__ready"; got != want {
		t.Errorf("the probe depends on %s, want %s", got, want)
	}
	if got := strings.Join(dependsOn(mod.ManagedResources["conn3x_file.web__site"]), ","); got != "data.conn3x_command.web__up" {
		t.Errorf("the step after the probe depends on %s", got)
	}
}

// probeFlushCircuit declares a probe "up" below the flush and a probe
// "before" above it.
func probeFlushCircuit(handlerCmd, when string) string {
	src := strings.Replace(flushCircuit, `flush "ready" {}`, `probe "before" {
    command = "true"
  }
  flush "ready" {`+when+`}
  probe "up" {
    command = "systemctl is-active nginx"
  }`, 1)
	return strings.Replace(src, `command = "nginx -t"`, `command = "`+handlerCmd+`"`, 1)
}

// A handler a flush runs can't read a probe below that flush: the probe
// waits for the flush's handler actions, which OpenTofu reports as an
// opaque cycle at plan (#2104).
func TestFlushHandlerReadsProbeBelow(t *testing.T) {
	src := probeFlushCircuit(`echo ${data.conn3x_command.web__up[each.key].stdout} ${data.conn3x_command.web__up[each.key].exit_code}`, "")
	_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	var errs hcl.Diagnostics
	for _, d := range diags {
		if d.Severity == hcl.DiagError {
			errs = append(errs, d)
		}
	}
	if len(errs) != 1 {
		t.Fatalf("%d errors, want 1: %v", len(errs), diags.Error())
	}
	d := errs[0]
	want := `Handler "check" runs at flush "ready" and reads probe "up", which is declared below that flush and waits for it. Move the probe above the flush, or read it in a step after the flush.`
	if d.Summary != "Handler reads a probe below its flush" || d.Detail != want {
		t.Errorf("got %q: %q", d.Summary, d.Detail)
	}
	if d.Subject == nil || !strings.HasPrefix(string(d.Subject.SliceBytes([]byte(src))), "data.conn3x_command.web__up") {
		t.Errorf("subject %v", d.Subject)
	}
}

// A handler a flush runs may read a probe above the flush.
func TestFlushHandlerReadsProbeAbove(t *testing.T) {
	src := probeFlushCircuit(`echo ${data.conn3x_command.web__before[each.key].stdout}`, "")
	if _, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src}); diags.HasErrors() {
		t.Fatal(diags.Error())
	}
}

// A flush's when can't read a probe below it either.
func TestFlushWhenReadsProbeBelow(t *testing.T) {
	src := probeFlushCircuit("nginx -t", "\n    when = data.conn3x_command.web__up[\"web1\"].exit_code == 0\n  ")
	_, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	var errs hcl.Diagnostics
	for _, d := range diags {
		if d.Severity == hcl.DiagError {
			errs = append(errs, d)
		}
	}
	if len(errs) != 1 {
		t.Fatalf("%d errors, want 1: %v", len(errs), diags.Error())
	}
	want := `The when of flush "ready" reads probe "up", which is declared below that flush and waits for it. Move the probe above the flush.`
	if d := errs[0]; d.Summary != "Flush reads a probe below it" || d.Detail != want {
		t.Errorf("got %q: %q", d.Summary, d.Detail)
	}
}

// A flush that runs no handler lowers its when into nothing, so it may
// read a probe below it.
func TestFlushWhenNoRunsReadsProbeBelow(t *testing.T) {
	src := probeFlushCircuit("nginx -t", "\n    when = data.conn3x_command.web__up[\"web1\"].exit_code == 0\n  ")
	src = strings.Replace(src, "notify = [handler.restart_nginx, handler.check]", "", 1)
	if _, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src}); diags.HasErrors() {
		t.Fatal(diags.Error())
	}
}

// restartReloadCircuit has hosts web1 and web2, a step that notifies
// NOTIFY, a flush when FLUSH is set, and HANDLERS.
func restartReloadCircuit(notify, flush, handlers string) string {
	return strings.NewReplacer("NOTIFY", notify, "FLUSH", flush, "HANDLERS", handlers).Replace(`
circuit "web" {
  hosts = { web1 = "203.0.113.10", web2 = "203.0.113.11" }
  ssh {
    user = "root"
  }
  step "conf" {
    file {
      path    = "/etc/falco/falco.yaml"
      content = "x"
    }
    notify = [NOTIFY]
  }
  FLUSH
HANDLERS
}
`)
}

func serviceHandler(name, unit, action string) string {
	a := ""
	if action != "" {
		a = "\n      action = \"" + action + "\""
	}
	return "  handler \"" + name + "\" {\n    service {\n      name = \"" + unit + "\"" + a + "\n    }\n  }\n"
}

// A reload run after a restart in the same flush, or at the end, is given
// that restart's name and runs on its host, so the provider can drop it
// where the restart restarts the same unit (#2424). Nothing else is.
func TestReloadAfterRestartWatchesIt(t *testing.T) {
	restart, reload := serviceHandler("restart", "falco", ""), serviceHandler("reload", "falco", "reload")
	const both = "handler.restart, handler.reload"
	for name, tc := range map[string]struct {
		notify, flush, handlers string
		want                    map[string]string // reload run => the restarts it watches; "" for none
	}{
		"restart then reload":       {both, "", restart + reload, map[string]string{"web__reload": "conn3x_service_action.web__restart"}},
		"at a flush":                {both, `flush "ready" {}`, restart + reload, map[string]string{"web__reload__ready": "conn3x_service_action.web__restart__ready"}},
		"reload then restart":       {both, "", reload + restart, map[string]string{"web__reload": ""}},
		"different units":           {both, "", serviceHandler("restart", "nginx", "") + reload, map[string]string{"web__reload": "conn3x_service_action.web__restart"}},
		"a reload alone":            {"handler.reload", "", restart + reload, map[string]string{"web__reload": ""}},
		"a try-reload":              {both, "", restart + serviceHandler("reload", "falco", "try-reload"), map[string]string{"web__reload": "conn3x_service_action.web__restart"}},
		"try-restart isn't restart": {both, "", serviceHandler("restart", "falco", "try-restart") + reload, map[string]string{"web__reload": ""}},
		"a command between":         {"handler.restart, handler.check, handler.reload", "", restart + "  handler \"check\" {\n    command {\n      command = \"falco --dry-run\"\n    }\n  }\n" + reload, map[string]string{"web__reload": "conn3x_service_action.web__restart"}},
		"two restarts":              {"handler.restart, handler.again, handler.reload", "", restart + serviceHandler("again", "falco", "") + reload, map[string]string{"web__reload": "conn3x_service_action.web__restart,conn3x_service_action.web__again"}},
		"notified twice":            {"handler.restart, handler.restart, handler.reload, handler.reload", "", restart + reload, map[string]string{"web__reload": "conn3x_service_action.web__restart"}},
	} {
		t.Run(name, func(t *testing.T) {
			mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": restartReloadCircuit(tc.notify, tc.flush, tc.handlers)})
			if diags.HasErrors() {
				t.Fatal(diags.Error())
			}
			for run, want := range tc.want {
				r := mod.ManagedResources["conn3x_service_action."+run]
				if r == nil {
					t.Fatalf("no %s; have %v", run, keys(mod.ManagedResources))
				}
				attr := r.Config.(*hclsyntax.Body).Attributes["restarts"]
				if want == "" {
					if attr != nil {
						t.Errorf("%s watches restarts %s, want none", run, resourceRefs(t, r, "restarts"))
					}
					continue
				}
				if attr == nil {
					t.Fatalf("%s watches no restarts, want %s", run, want)
				}
				// each.key picks the restart's run on the reload's host.
				if got := resourceRefs(t, r, "restarts"); got != want+",each.key" && got != strings.ReplaceAll(want, ",", ",each.key,")+",each.key" {
					t.Errorf("%s watches %s, want %s", run, got, want)
				}
			}
			for _, r := range mod.ManagedResources {
				if _, ok := tc.want[r.Name]; !ok && r.Config.(*hclsyntax.Body).Attributes["restarts"] != nil {
					t.Errorf("%s watches restarts, though it isn't a reload after one", r.Name)
				}
			}
		})
	}
}

// A restart at a flush and a reload at the end are in different runs, so
// the reload watches no restart: the flush's restart ran before the steps
// that notify the reload below it changed anything.
func TestReloadWatchesOnlyItsOwnFlush(t *testing.T) {
	src := strings.Replace(restartReloadCircuit("handler.restart", `flush "ready" {}`, serviceHandler("restart", "falco", "")+serviceHandler("reload", "falco", "reload")),
		"  FLUSH", "", 1)
	src = strings.Replace(src, `flush "ready" {}`, `flush "ready" {}
  step "rules" {
    file {
      path    = "/etc/falco/rules.d/x.yaml"
      content = "y"
    }
    notify = [handler.reload]
  }`, 1)
	mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
	if diags.HasErrors() {
		t.Fatal(diags.Error())
	}
	if mod.ManagedResources["conn3x_service_action.web__restart__ready"] == nil {
		t.Fatalf("no flushed restart; have %v", keys(mod.ManagedResources))
	}
	r := mod.ManagedResources["conn3x_service_action.web__reload"]
	if r == nil {
		t.Fatalf("no reload at the end; have %v", keys(mod.ManagedResources))
	}
	if attr := r.Config.(*hclsyntax.Body).Attributes["restarts"]; attr != nil {
		t.Errorf("the end's reload watches %s", resourceRefs(t, r, "restarts"))
	}
}

// Each host's reload reads its own host's restart: per host, the edge is
// one Conn3xHostEdge keeps to that host, and the value is the restart's
// run there, or nothing where the restart's when left it out.
func TestReloadWatchesItsHostsRestart(t *testing.T) {
	for flush, suffix := range map[string]string{"": "", `flush "ready" {}`: "__ready"} {
		src := restartReloadCircuit("handler.restart, handler.reload", flush,
			strings.Replace(serviceHandler("restart", "falco", ""), "    service {", "    when = each.key == \"web1\"\n    service {", 1)+serviceHandler("reload", "falco", "reload"))
		src = strings.Replace(src, "  ssh {\n", "  strategy = \"per_host\"\n  ssh {\n", 1)
		mod, diags := loadCircuitModule(t, map[string]string{"main.circuit.hcl": src})
		if diags.HasErrors() {
			t.Fatal(diags.Error())
		}
		r := mod.ManagedResources["conn3x_service_action.web__reload"+suffix]
		attr := r.Config.(*hclsyntax.Body).Attributes["restarts"]
		if attr == nil {
			t.Fatalf("%q: the reload watches no restart", flush)
		}
		for _, tr := range attr.Expr.Variables() {
			if tr.RootName() == "conn3x_service_action" && !Conn3xHostEdge(r, tr.SourceRange()) {
				t.Errorf("%q: per host, the reload's edge to %s isn't kept to its host", flush, traversalString(tr))
			}
		}
		// The restart has an instance on web1 only.
		restart := cty.ObjectVal(map[string]cty.Value{"web1": cty.ObjectVal(map[string]cty.Value{"name": cty.StringVal("falco"), "runs": cty.True})})
		for host, want := range map[string]int{"web1": 1, "web2": 0} {
			ctx := &hcl.EvalContext{Variables: map[string]cty.Value{
				"each":                  cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal(host)}),
				"conn3x_service_action": cty.ObjectVal(map[string]cty.Value{"web__restart" + suffix: restart}),
			}}
			v, d := attr.Expr.Value(ctx)
			if d.HasErrors() {
				t.Fatalf("%q %s: %v", flush, host, d.Error())
			}
			if got := v.Index(cty.NumberIntVal(0)).LengthInt(); got != want {
				t.Errorf("%q %s: the reload sees %d restarts, want %d: %#v", flush, host, got, want, v)
			}
		}
	}
}
