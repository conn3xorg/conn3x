// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh/sshtest"
	"github.com/opentofu/opentofu/internal/providers"
)

const zfsType = "conn3x_zfs_dataset"

// zfsHost is a host whose zfs is a stub that keeps one dataset in dir,
// run by the real shell so stderr stays apart from stdout, as zfs's
// "dataset does not exist" needs.
type zfsHost struct {
	dir string
	srv *sshtest.Server
}

const zfsHostStub = `#!/bin/sh
printf '%s\n' "$*" >> "$STUB_DIR/log"
eval "name=\${$#}"
case $1 in
get) [ -f "$STUB_DIR/props" ] || { echo "cannot open '$name': dataset does not exist" >&2; exit 1; }; cat "$STUB_DIR/props" ;;
create) printf 'type\tfilesystem\t-\ncompression\tlz4\tlocal\n' > "$STUB_DIR/props" ;;
list) echo "$name" ;;
destroy) rm "$STUB_DIR/props" ;;
*) exit 2 ;;
esac
`

func (z *zfsHost) ssh(t *testing.T) map[string]cty.Value {
	z.dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(z.dir, "zfs"), []byte(zfsHostStub), 0o755); err != nil {
		t.Fatal(err)
	}
	s := sshtest.New(t)
	z.srv = s
	s.Env = []string{"PATH=" + z.dir + ":" + os.Getenv("PATH"), "STUB_DIR=" + z.dir}
	return map[string]cty.Value{
		"host":             cty.StringVal(s.Host),
		"port":             cty.NumberIntVal(int64(s.Port)),
		"user":             cty.StringVal("root"),
		"private_key_file": cty.StringVal(s.KeyFile(t)),
		"known_hosts_file": cty.StringVal(s.KnownHosts(t)),
		"agent":            cty.False,
	}
}

func (z *zfsHost) log() string {
	b, _ := os.ReadFile(filepath.Join(z.dir, "log"))
	return string(b)
}

func (z *zfsHost) exists() bool {
	_, err := os.Stat(filepath.Join(z.dir, "props"))
	return err == nil
}

func zfsStep(host map[string]cty.Value, extra map[string]cty.Value) cty.Value {
	attrs := map[string]cty.Value{"name": cty.StringVal("tank/data"), "properties": cty.MapVal(map[string]cty.Value{"compression": cty.StringVal("lz4")})}
	for k, v := range extra {
		attrs[k] = v
	}
	return eosStep(zfsType, attrs, host)
}

// A new name replaces and anything else updates in place; removing the
// step leaves the dataset unless the state it removes has force.
func TestZFSDatasetPlanAndRemove(t *testing.T) {
	h := &zfsHost{}
	host := h.ssh(t)
	cfg := zfsStep(host, nil)
	state, err := unitCreate(t, zfsType, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !h.exists() || !state.GetAttr("in_sync").True() || !strings.Contains(h.log(), "create -o compression=lz4 -- tank/data\n") {
		t.Fatalf("state %#v, log:\n%s", state, h.log())
	}
	p, _ := New()
	plan := func(cfg cty.Value) providers.PlanResourceChangeResponse {
		proposed := cfg.AsValueMap()
		proposed["id"], proposed["revision"], proposed["in_sync"] = state.GetAttr("id"), state.GetAttr("revision"), state.GetAttr("in_sync")
		resp := p.PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: zfsType, PriorState: state, ProposedNewState: cty.ObjectVal(proposed), Config: cfg})
		if resp.Diagnostics.HasErrors() {
			t.Fatal(resp.Diagnostics.Err())
		}
		return resp
	}
	if r := plan(cfg); !r.PlannedState.RawEquals(state) {
		t.Errorf("an unchanged step planned a change:\n%#v\n%#v", state, r.PlannedState)
	}
	for name, extra := range map[string]map[string]cty.Value{
		"type":       {"type": cty.StringVal("volume"), "volsize": cty.StringVal("1G")},
		"properties": {"properties": cty.MapVal(map[string]cty.Value{"compression": cty.StringVal("zstd")})},
		"force":      {"force": cty.True},
	} {
		if r := plan(zfsStep(host, extra)); len(r.RequiresReplace) != 0 || r.PlannedState.GetAttr("in_sync").IsKnown() {
			t.Errorf("%s updates in place: %v %#v", name, r.RequiresReplace, r.PlannedState)
		}
	}

	remove := func(prior cty.Value) {
		t.Helper()
		resp := p.ApplyResourceChange(ctx, providers.ApplyResourceChangeRequest{TypeName: zfsType, PriorState: prior, PlannedState: cty.NullVal(prior.Type())})
		if resp.Diagnostics.HasErrors() {
			t.Fatal(resp.Diagnostics.Err())
		}
	}
	before := h.log()
	remove(state)
	if !h.exists() || h.log() != before {
		t.Errorf("removal without force reached the host:\n%s", h.log())
	}
	// It doesn't even dial: a host that's gone doesn't stop the removal.
	gone := state.AsValueMap()
	conn := gone["ssh"].AsValueMap()
	conn["port"] = cty.NumberIntVal(1)
	gone["ssh"] = cty.ObjectVal(conn)
	remove(cty.ObjectVal(gone))
	vals := state.AsValueMap()
	vals["force"] = cty.True
	remove(cty.ObjectVal(vals))
	if h.exists() || !strings.Contains(h.log(), "destroy -- tank/data\n") {
		t.Errorf("removal with force left it:\n%s", h.log())
	}
}

// No change to what the step is, or which machine it's on, replaces it,
// since the removal half of a replacement destroys the old dataset with
// force: each plans an update that apply refuses, leaving the host and
// state alone.
func TestZFSDatasetNeverReplaces(t *testing.T) {
	h := &zfsHost{}
	host := h.ssh(t)
	cfg := zfsStep(host, map[string]cty.Value{"force": cty.True})
	state, err := unitCreate(t, zfsType, cfg)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := New()
	other := sshtest.NewKeys(t).Host.PublicKey()
	port := int64(h.srv.Port)
	addr := func(p int64) string { return net.JoinHostPort(host["host"].AsString(), strconv.FormatInt(p, 10)) }
	kh := filepath.Join(t.TempDir(), "known_hosts")
	lines := sshtest.KnownHostsLine(addr(port), h.srv.HostKey) + "\n" + sshtest.KnownHostsLine(addr(port+1), other) + "\n"
	if err := os.WriteFile(kh, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	prior := withSSHAttrs(state, map[string]cty.Value{"known_hosts_file": cty.StringVal(kh)})
	for name, c := range map[string]struct {
		ssh  map[string]cty.Value
		name string
		want string
	}{
		"a new name":                  {name: "tank/other", want: "name changed from tank/data to tank/other"},
		"a new host":                  {ssh: map[string]cty.Value{"host": cty.StringVal("localhost")}, want: "another machine"},
		"another machine, new port":   {ssh: map[string]cty.Value{"port": cty.NumberIntVal(port + 1)}, want: "another machine"},
		"a new name, force taken off": {name: "tank/other", want: "Remove the step"},
	} {
		t.Run(name, func(t *testing.T) {
			conn := map[string]cty.Value{}
			for k, v := range host {
				conn[k] = v
			}
			conn["known_hosts_file"] = cty.StringVal(kh)
			for k, v := range c.ssh {
				conn[k] = v
			}
			extra := map[string]cty.Value{"force": cty.True}
			if c.name != "" {
				extra["name"] = cty.StringVal(c.name)
			}
			if strings.Contains(name, "force taken off") {
				extra["force"] = cty.False
			}
			cfg := zfsStep(conn, extra)
			proposed := cfg.AsValueMap()
			proposed["id"], proposed["revision"], proposed["in_sync"] = prior.GetAttr("id"), prior.GetAttr("revision"), prior.GetAttr("in_sync")
			plan := p.PlanResourceChange(ctx, providers.PlanResourceChangeRequest{TypeName: zfsType, PriorState: prior, ProposedNewState: cty.ObjectVal(proposed), Config: cfg})
			if plan.Diagnostics.HasErrors() || len(plan.RequiresReplace) != 0 {
				t.Fatalf("plan: %v, replace %#v", plan.Diagnostics.Err(), plan.RequiresReplace)
			}
			before := h.log()
			resp := p.ApplyResourceChange(ctx, providers.ApplyResourceChangeRequest{TypeName: zfsType, PriorState: prior, PlannedState: plan.PlannedState, Config: cfg})
			if err := resp.Diagnostics.Err(); err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "Remove the step") {
				t.Errorf("apply: %v", err)
			}
			if h.log() != before || !h.exists() {
				t.Errorf("the host changed:\n%s", h.log())
			}
		})
	}
}

func TestZFSDatasetValidate(t *testing.T) {
	p, _ := New()
	str := cty.StringVal
	for name, c := range map[string]struct {
		attrs map[string]cty.Value
		want  string
	}{
		"a snapshot":   {map[string]cty.Value{"name": str("tank/data@now")}, "snapshot"},
		"a flag":       {map[string]cty.Value{"name": str("-r/data")}, "pool/dataset"},
		"no volsize":   {map[string]cty.Value{"type": str("volume")}, "volsize"},
		"a prompt":     {map[string]cty.Value{"properties": cty.MapVal(map[string]cty.Value{"keylocation": str("prompt")})}, "keylocation"},
		"a bad name":   {map[string]cty.Value{"properties": cty.MapVal(map[string]cty.Value{"Bad Name": str("1")})}, "property name"},
		"a newline":    {map[string]cty.Value{"properties": cty.MapVal(map[string]cty.Value{"com.example:x": str("a\nb")})}, "newline"},
		"another type": {map[string]cty.Value{"type": str("snapshot")}, "type"},
	} {
		resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: zfsType, Config: zfsStep(nil, c.attrs)})
		if err := resp.Diagnostics.Err(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	if resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: zfsType, Config: zfsStep(nil, nil)}); resp.Diagnostics.HasErrors() {
		t.Errorf("a plain step: %v", resp.Diagnostics.Err())
	}
	resp := p.ValidateResourceConfig(ctx, providers.ValidateResourceConfigRequest{TypeName: zfsType, Config: zfsStep(nil, map[string]cty.Value{"force": cty.True})})
	if len(resp.Diagnostics) != 1 || !strings.Contains(resp.Diagnostics[0].Description().Summary, "force can destroy data") {
		t.Errorf("force: %v", resp.Diagnostics)
	}
}
