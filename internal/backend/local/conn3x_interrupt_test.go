// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package local

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/addrs"
	"github.com/opentofu/opentofu/internal/backend"
	"github.com/opentofu/opentofu/internal/plugins"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tofu"
)

// ctxProvider is a mock provider whose apply sees the context OpenTofu
// passes it, which tofu.MockProvider's ApplyResourceChangeFn doesn't.
type ctxProvider struct {
	*tofu.MockProvider
	apply func(context.Context, providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse
}

func (p ctxProvider) ApplyResourceChange(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	return p.apply(ctx, req)
}

// interruptedApply applies testdata/apply-interrupt, where foo takes 2 s
// and baz needs foo, calling interrupt once foo has started. It returns
// whether foo's context was cancelled, whether baz started, and stderr.
func interruptedApply(t *testing.T, interrupt func(*backend.RunningOperation)) (fooCancelled, bazStarted bool, b *Local, stderr string) {
	b = TestLocal(t)
	mock := TestLocalProvider(t, b, "test", applyFixtureSchema())
	started := make(chan struct{})
	var cancelled, baz atomic.Bool
	p := ctxProvider{MockProvider: mock, apply: func(ctx context.Context, req providers.ApplyResourceChangeRequest) (resp providers.ApplyResourceChangeResponse) {
		if req.PlannedState.GetAttr("ami").RawEquals(cty.StringVal("bar")) {
			close(started)
			select {
			case <-time.After(2 * time.Second):
				return providers.ApplyResourceChangeResponse{NewState: cty.ObjectVal(map[string]cty.Value{"id": cty.StringVal("yes"), "ami": cty.StringVal("bar")})}
			case <-ctx.Done():
				cancelled.Store(true)
				resp.Diagnostics = resp.Diagnostics.Append(errors.New("killed"))
				return resp
			}
		}
		baz.Store(true)
		return providers.ApplyResourceChangeResponse{NewState: req.PlannedState}
	}}
	b.ContextOpts.Plugins = plugins.NewLibrary(map[addrs.Provider]providers.Factory{
		addrs.NewDefaultProvider("test"): providers.FactoryFixed(p),
	}, nil)

	op, done := testOperationApply(t, "./testdata/apply-interrupt")
	op.AutoApprove = true
	run, err := b.Operation(context.Background(), op)
	if err != nil {
		t.Fatal(err)
	}
	<-started
	interrupt(run)
	<-run.Done()
	time.Sleep(100 * time.Millisecond) // a cancelled apply returns before foo sees it
	return cancelled.Load(), baz.Load(), b, done(t).Stderr()
}

// The first interrupt lets the step running finish and starts no other:
// foo's context isn't cancelled, baz never starts, and the state records
// foo (#2338).
func TestApply_interruptOnceFinishesRunningStep(t *testing.T) {
	cancelled, baz, b, stderr := interruptedApply(t, func(run *backend.RunningOperation) {
		time.Sleep(500 * time.Millisecond)
		run.Stop()
	})
	if cancelled {
		t.Error("the first interrupt cancelled the step running")
	}
	if baz {
		t.Error("a step started after the interrupt")
	}
	if !strings.Contains(stderr, "execution halted") {
		t.Errorf("no halt reported:\n%s", stderr)
	}
	checkState(t, b.StateOutPath, `
test_instance.foo:
  ID = yes
  provider = provider["registry.opentofu.org/hashicorp/test"]
  ami = bar
`)
}

// A second interrupt cancels the context the step running was given.
func TestApply_interruptTwiceCancelsRunningStep(t *testing.T) {
	cancelled, baz, _, _ := interruptedApply(t, func(run *backend.RunningOperation) {
		time.Sleep(500 * time.Millisecond)
		run.Stop()
		time.Sleep(100 * time.Millisecond)
		run.Cancel()
	})
	if !cancelled {
		t.Error("the second interrupt didn't cancel the step running")
	}
	if baz {
		t.Error("a step started after the interrupt")
	}
}
