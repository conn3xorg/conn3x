// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/modules/kernelargs"
	"github.com/opentofu/opentofu/internal/providers"
)

const kernelArgsType = "conn3x_kernel_args"

// grubbyHost is a Rocky Linux host with one boot entry that grubby edits.
type grubbyHost struct {
	mu      sync.Mutex
	entry   string
	kernel  string
	scripts []string
}

var grubbyArgs = regexp.MustCompile(`'--(args|remove-args)=([^']*)'`)

func (g *grubbyHost) answer(script string) (string, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.scripts = append(g.scripts, script)
	switch {
	case strings.Contains(script, "mktemp -d /var/tmp/conn3x-kernel-args"):
		return "/var/tmp/conn3x-kernel-args.Ab12Cd\n", 0
	case strings.Contains(script, "grubby --update-kernel=ALL"):
		s := kernelargs.Spec{Args: map[string]string{}}
		for _, m := range grubbyArgs.FindAllStringSubmatch(script, -1) {
			for _, a := range strings.Fields(m[2]) {
				if m[1] == "args" {
					k, v, _ := strings.Cut(a, "=")
					s.Args[k] = v
				} else {
					s.Remove = append(s.Remove, a)
				}
			}
		}
		g.entry = strings.Join(s.Update(strings.Fields(g.entry)), " ")
		g.kernel = g.entry
	case strings.Contains(script, `echo "f $fam"`):
		out := "f redhat\np root=/dev/vda1 ro rhgb\ng index=0\ng kernel=\"/boot/vmlinuz-6.12\"\ng args=\"" + g.entry + "\"\n"
		if g.kernel != "" {
			out += "k " + g.kernel + "\n"
		}
		return out, 0
	}
	return "", 0
}

func (g *grubbyHost) ran(what string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, s := range g.scripts {
		if strings.Contains(s, what) {
			n++
		}
	}
	return n
}

func kernelArgsStep(host map[string]cty.Value, attrs map[string]cty.Value) cty.Value {
	a := map[string]cty.Value{
		"args":   cty.MapVal(map[string]cty.Value{"systemd.unified_cgroup_hierarchy": cty.StringVal("1"), "quiet": cty.StringVal("")}),
		"remove": cty.ListVal([]cty.Value{cty.StringVal("rhgb")}),
	}
	for k, v := range attrs {
		a[k] = v
	}
	return eosStep(kernelArgsType, a, host)
}

func kernelArgsPlan(t *testing.T, prior, cfg cty.Value) providers.PlanResourceChangeResponse {
	t.Helper()
	p, _ := New()
	proposed := cfg.AsValueMap()
	for _, a := range []string{"id", "revision", "in_sync", "reboot_required", "on_remove"} {
		proposed[a] = prior.GetAttr(a)
	}
	resp := p.PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: kernelArgsType, PriorState: prior, ProposedNewState: cty.ObjectVal(proposed), Config: cfg})
	if resp.Diagnostics.HasErrors() {
		t.Fatalf("plan: %v", resp.Diagnostics.Err())
	}
	return resp
}

func TestKernelArgsAppliesAndSettles(t *testing.T) {
	g := &grubbyHost{entry: "ro rhgb"}
	host := unitHost(t, g.answer)
	state, err := unitCreate(t, kernelArgsType, kernelArgsStep(host, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !state.GetAttr("in_sync").True() || !state.GetAttr("reboot_required").True() {
		t.Errorf("state %#v", state)
	}
	if g.entry != "ro quiet systemd.unified_cgroup_hierarchy=1" || g.ran("grubby --update-kernel=ALL") != 1 {
		t.Errorf("entry %q after %d grubby runs", g.entry, g.ran("grubby --update-kernel=ALL"))
	}

	if state, err = unitRead(kernelArgsType, state); err != nil {
		t.Fatal(err)
	}
	if plan := kernelArgsPlan(t, state, kernelArgsStep(host, nil)); !plan.PlannedState.RawEquals(state) {
		t.Errorf("an applied step plans a change:\n%#v\n%#v", state, plan.PlannedState)
	}

	// A new value is an update, and reboot_required is known after it.
	plan := kernelArgsPlan(t, state, kernelArgsStep(host, map[string]cty.Value{"args": cty.MapVal(map[string]cty.Value{"quiet": cty.StringVal("")})}))
	if plan.PlannedState.GetAttr("in_sync").IsKnown() || plan.PlannedState.GetAttr("reboot_required").IsKnown() || len(plan.RequiresReplace) != 0 {
		t.Errorf("plan %#v, replace %v", plan.PlannedState, plan.RequiresReplace)
	}

	// Someone took an argument out by hand.
	g.entry = "ro quiet"
	if state, err = unitRead(kernelArgsType, state); err != nil || state.GetAttr("in_sync").True() {
		t.Fatalf("drift read %#v, %v", state, err)
	}
}

func TestKernelArgsRemoval(t *testing.T) {
	g := &grubbyHost{entry: "ro rhgb"}
	host := unitHost(t, g.answer)
	p, _ := New()
	state, err := unitCreate(t, kernelArgsType, kernelArgsStep(host, map[string]cty.Value{"on_remove": cty.StringVal(onRemoveDelete)}))
	if err != nil {
		t.Fatal(err)
	}
	resp := p.ApplyResourceChange(ctx, providers.ApplyResourceChangeRequest{TypeName: kernelArgsType, PriorState: state, PlannedState: cty.NullVal(state.Type())})
	if resp.Diagnostics.HasErrors() {
		t.Fatal(resp.Diagnostics.Err())
	}
	// Only what args set goes; rhgb isn't put back.
	if g.entry != "ro" || g.ran("'--remove-args=quiet systemd.unified_cgroup_hierarchy'") != 1 {
		t.Errorf("entry %q", g.entry)
	}
}

func TestKernelArgsNamesTheHost(t *testing.T) {
	host := unitHost(t, (&unitScripts{}).on("/etc/os-release", "alpine").answer)
	// unitScripts can't return exit 3, so an unsupported host reads as a
	// garbled one here; the module tests cover the message.
	_, err := unitCreate(t, kernelArgsType, kernelArgsStep(host, nil))
	if err == nil || !strings.Contains(err.Error(), host["host"].AsString()) {
		t.Errorf("got %v", err)
	}
}

func TestKernelArgsValidate(t *testing.T) {
	p, _ := New()
	str := cty.StringVal
	for name, c := range map[string]struct {
		attrs map[string]cty.Value
		want  string
	}{
		"nothing":    {map[string]cty.Value{"args": cty.NullVal(cty.Map(cty.String)), "remove": cty.NullVal(cty.List(cty.String))}, "set args, remove or both"},
		"injection":  {map[string]cty.Value{"args": cty.MapVal(map[string]cty.Value{"quiet": str("$(reboot)")})}, "no spaces, quotes, $"},
		"quote":      {map[string]cty.Value{"args": cty.MapVal(map[string]cty.Value{"a": str(`"`)})}, "no spaces, quotes"},
		"name":       {map[string]cty.Value{"remove": cty.ListVal([]cty.Value{str("--help")})}, "isn't a kernel parameter name"},
		"both":       {map[string]cty.Value{"remove": cty.ListVal([]cty.Value{str("quiet")})}, "in both args and remove"},
		"on_remove":  {map[string]cty.Value{"on_remove": str("purge")}, "on_remove must be"},
		"null value": {map[string]cty.Value{"args": cty.MapVal(map[string]cty.Value{"quiet": cty.NullVal(cty.String)})}, "holds a null"},
		"null name":  {map[string]cty.Value{"remove": cty.ListVal([]cty.Value{cty.NullVal(cty.String)})}, "holds a null"},
		"root":       {map[string]cty.Value{"args": cty.MapVal(map[string]cty.Value{"root": str("/dev/sda1")})}, "bootloader"},
	} {
		resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: kernelArgsType, Config: kernelArgsStep(nil, c.attrs)})
		if err := resp.Diagnostics.Err(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	for name, attrs := range map[string]map[string]cty.Value{
		"args and remove": nil,
		"remove only":     {"args": cty.NullVal(cty.Map(cty.String))},
		"unknown":         {"args": cty.UnknownVal(cty.Map(cty.String))},
	} {
		if resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: kernelArgsType, Config: kernelArgsStep(nil, attrs)}); resp.Diagnostics.HasErrors() {
			t.Errorf("%s: %v", name, resp.Diagnostics.Err())
		}
	}
}
