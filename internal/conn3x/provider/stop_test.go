// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/providers"
)

// OpenTofu asks providers to stop through Stop, not by cancelling the
// context it passes to apply, so Stop must end SSH reads already running.
func TestStopCancelsWorkInFlight(t *testing.T) {
	pi, _ := New()
	p := pi.(*Provider)
	ctx, done := p.withStop(context.Background())
	defer done()
	if err := p.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("Stop didn't cancel the context of work in flight")
	}
}

// slowHost is a fake host whose command step takes 2 s, or ends early,
// with an error, when its context is cancelled.
type slowHost struct{ runs, killed atomic.Int32 }

func (h *slowHost) step(p *Provider, ctx context.Context) providers.ApplyResourceChangeResponse {
	rt := resourceTypes["conn3x_command"]
	rt.apply = func(ctx context.Context, req providers.ApplyResourceChangeRequest) (resp providers.ApplyResourceChangeResponse) {
		h.runs.Add(1)
		select {
		case <-time.After(2 * time.Second):
			return providers.ApplyResourceChangeResponse{NewState: req.PlannedState}
		case <-ctx.Done():
			h.killed.Add(1)
			resp.Diagnostics = resp.Diagnostics.Append(errors.New("killed"))
			return resp
		}
	}
	planned := objFor(rt.schema(), map[string]cty.Value{"command": cty.StringVal("sleep 2"), "revision": cty.StringVal("r1")})
	return p.applyStep(ctx, rt, providers.ApplyResourceChangeRequest{
		TypeName: "conn3x_command", PriorState: cty.NullVal(planned.Type()), PlannedState: planned, Config: planned,
	})
}

// stopAfter calls p.Stop after d, as an interrupt would, and returns a
// channel closed once it has.
func stopAfter(p *Provider, d time.Duration, also func()) <-chan struct{} {
	done := make(chan struct{})
	time.AfterFunc(d, func() { _ = p.Stop(context.Background()); also(); close(done) })
	return done
}

// The first interrupt lets a step already running finish, and the next
// step doesn't start (#2338).
func TestStopLetsRunningStepFinish(t *testing.T) {
	pi, _ := New()
	p := pi.(*Provider)
	h := &slowHost{}
	defer func(c <-chan struct{}) { <-c }(stopAfter(p, 500*time.Millisecond, func() {}))
	first := h.step(p, context.Background())
	if first.Diagnostics.HasErrors() || first.NewState.IsNull() {
		t.Fatalf("the step running at the interrupt didn't finish: %v", first.Diagnostics.Err())
	}
	next := h.step(p, context.Background())
	if !next.Diagnostics.HasErrors() || !strings.Contains(next.Diagnostics.Err().Error(), "not started, because the run was interrupted") {
		t.Fatalf("the next step wasn't refused: %v", next.Diagnostics.Err())
	}
	if !next.NewState.IsNull() {
		t.Errorf("a step not started has state %#v", next.NewState)
	}
	if h.runs.Load() != 1 || h.killed.Load() != 0 {
		t.Errorf("ran %d steps, killed %d; want 1 and 0", h.runs.Load(), h.killed.Load())
	}
}

// A second interrupt, which cancels the context apply was given, kills
// the step running, as the first did before #2338.
func TestSecondInterruptKillsRunningStep(t *testing.T) {
	pi, _ := New()
	p := pi.(*Provider)
	h := &slowHost{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer func(c <-chan struct{}) { <-c }(stopAfter(p, 500*time.Millisecond, cancel))
	start := time.Now()
	resp := h.step(p, ctx)
	if !resp.Diagnostics.HasErrors() || h.killed.Load() != 1 || time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("the step wasn't killed: killed %d after %s (%v)", h.killed.Load(), time.Since(start), resp.Diagnostics.Err())
	}
}

// A step left to finish is killed once the grace has passed.
func TestStopGraceKillsRunningStep(t *testing.T) {
	pi, _ := New()
	p := pi.(*Provider)
	p.grace = 200 * time.Millisecond
	h := &slowHost{}
	defer func(c <-chan struct{}) { <-c }(stopAfter(p, 100*time.Millisecond, func() {}))
	if resp := h.step(p, context.Background()); !resp.Diagnostics.HasErrors() || h.killed.Load() != 1 {
		t.Fatalf("the step outlived stopGrace: %v", resp.Diagnostics.Err())
	}
}
