// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/providers"
)

func TestFetchPlansKeyOnDest(t *testing.T) {
	for rt, attrs := range map[string][2]map[string]cty.Value{
		"conn3x_download": {
			{"dest": cty.StringVal("/opt/a"), "url": cty.StringVal("https://example.com/a"), "sha256": cty.StringVal(sum64)},
			{"dest": cty.StringVal("/opt/a"), "url": cty.StringVal("https://example.com/b"), "sha256": cty.StringVal(sum64)},
		},
		"conn3x_archive": {
			{"dest": cty.StringVal("/opt/a"), "src": cty.StringVal("/tmp/a.tgz"), "creates": cty.StringVal("/opt/a/x")},
			{"dest": cty.StringVal("/opt/a"), "src": cty.StringVal("/tmp/b.tgz"), "creates": cty.StringVal("/opt/a/x")},
		},
		"conn3x_git": {
			{"dest": cty.StringVal("/srv/app"), "repo": cty.StringVal("https://example.com/a.git")},
			{"dest": cty.StringVal("/srv/app"), "repo": cty.StringVal("https://example.com/a.git"), "ref": cty.StringVal("v2")},
		},
	} {
		r := resourceTypes[rt]
		cfg := objFor(r.schema(), attrs[0])
		created := r.plan(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(cfg.Type()), ProposedNewState: cfg, Config: cfg}).PlannedState
		if got := created.GetAttr("id"); !got.RawEquals(cty.StringVal("203.0.113.10:" + rt[len("conn3x_"):] + ":" + attrs[0]["dest"].AsString())) {
			t.Errorf("%s: id = %#v", rt, got)
		}
		next := objFor(r.schema(), attrs[1])
		resp := r.plan(providers.PlanResourceChangeRequest{PriorState: withSync(created, true), ProposedNewState: next, Config: next})
		if len(resp.RequiresReplace) != 0 || resp.PlannedState.GetAttr("in_sync").IsKnown() {
			t.Errorf("%s: a changed setting must update in place: %v", rt, resp.RequiresReplace)
		}
	}
}

// The commit is only known once apply has resolved the ref.
func TestGitCommitIsUnknownUntilApplied(t *testing.T) {
	r := resourceTypes["conn3x_git"]
	cfg := objFor(r.schema(), map[string]cty.Value{"dest": cty.StringVal("/srv/app"), "repo": cty.StringVal("https://example.com/a.git")})
	created := r.plan(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(cfg.Type()), ProposedNewState: cfg, Config: cfg}).PlannedState
	if created.GetAttr("commit").IsKnown() {
		t.Fatal("commit known before apply")
	}
	vals := withSync(created, true).AsValueMap()
	vals["id"], vals["commit"] = cty.StringVal("x"), cty.StringVal("7fd1a60b01f91b314f59955a4e4d4e80d8edf11d")
	prior := cty.ObjectVal(vals)
	same := r.plan(providers.PlanResourceChangeRequest{PriorState: prior, ProposedNewState: prior, Config: prior}).PlannedState
	if !same.GetAttr("commit").RawEquals(prior.GetAttr("commit")) {
		t.Fatal("an in-sync checkout must keep its commit")
	}
}

// depth is a whole number of commits, 1 or more; anything else is refused
// rather than read as the whole history (#1182).
func TestGitDepthValidates(t *testing.T) {
	r := resourceTypes["conn3x_git"]
	for depth, ok := range map[float64]bool{1: true, 50: true, 0: false, -1: false, 1.5: false} {
		cfg := objFor(r.schema(), map[string]cty.Value{"dest": cty.StringVal("/srv/app"), "repo": cty.StringVal("https://example.com/a.git"), "depth": cty.NumberFloatVal(depth)})
		if diags := r.validate(cfg); diags.HasErrors() == ok {
			t.Errorf("depth %v: errors %v, want ok %v", depth, diags.Err(), ok)
		}
	}
}

// headers_wo stays out of the plan, and both header maps reach the
// download, checked before anything runs (#1181).
func TestDownloadHeaders(t *testing.T) {
	r := resourceTypes["conn3x_download"]
	attrs := map[string]cty.Value{
		"dest": cty.StringVal("/opt/a"), "url": cty.StringVal("https://example.com/a"), "sha256": cty.StringVal(sum64),
		"headers":    cty.MapVal(map[string]cty.Value{"Accept": cty.StringVal("application/octet-stream")}),
		"headers_wo": cty.MapVal(map[string]cty.Value{"PRIVATE-TOKEN": cty.StringVal("s3cret")}),
	}
	cfg := objFor(r.schema(), attrs)
	planned := r.plan(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(cfg.Type()), ProposedNewState: cfg, Config: cfg}).PlannedState
	if !planned.GetAttr("headers_wo").IsNull() {
		t.Fatal("headers_wo is in the plan")
	}
	if got := downloadFrom(cfg).Headers; got["Accept"] != "application/octet-stream" || got["PRIVATE-TOKEN"] != "s3cret" {
		t.Fatalf("headers: %v", got)
	}
	attrs["headers_wo"] = cty.MapVal(map[string]cty.Value{"X-Token": cty.StringVal("a\nInjected: 1")})
	if diags := r.validate(objFor(r.schema(), attrs)); !diags.HasErrors() || strings.Contains(diags.Err().Error(), "Injected") {
		t.Fatalf("a header with a line break: %v", diags.Err())
	}
}

const sum64 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

// user replaces the step when it changes, since git won't work in a checkout
// someone else owns, but it isn't part of the id, so a step from before it
// existed plans the same id and nothing to replace. A bad name is refused
// (#1853).
func TestGitUser(t *testing.T) {
	r := resourceTypes["conn3x_git"]
	base := map[string]cty.Value{"dest": cty.StringVal("/srv/app"), "repo": cty.StringVal("https://example.com/a.git")}
	cfg := objFor(r.schema(), base)
	created := withSync(r.plan(providers.PlanResourceChangeRequest{PriorState: cty.NullVal(cfg.Type()), ProposedNewState: cfg, Config: cfg}).PlannedState, true)
	same := r.plan(providers.PlanResourceChangeRequest{PriorState: created, ProposedNewState: cfg, Config: cfg})
	if len(same.RequiresReplace) != 0 || !same.PlannedState.GetAttr("id").RawEquals(created.GetAttr("id")) {
		t.Errorf("no user: replace %v, id %#v", same.RequiresReplace, same.PlannedState.GetAttr("id"))
	}
	with := map[string]cty.Value{"user": cty.StringVal("deploy")}
	for k, v := range base {
		with[k] = v
	}
	next := objFor(r.schema(), with)
	resp := r.plan(providers.PlanResourceChangeRequest{PriorState: created, ProposedNewState: next, Config: next})
	if len(resp.RequiresReplace) != 1 || !resp.RequiresReplace[0].Equals(cty.GetAttrPath("user")) {
		t.Errorf("a new user must replace the step: %v", resp.RequiresReplace)
	}
	if got := gitFrom(next).User; got != "deploy" {
		t.Errorf("gitFrom user = %q", got)
	}
	with["user"] = cty.StringVal("no such user")
	if diags := r.validate(objFor(r.schema(), with)); !diags.HasErrors() || !strings.Contains(diags.Err().Error(), "user") {
		t.Errorf("a bad user name: %v", diags.Err())
	}
}
