// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package local

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/addrs"
	"github.com/opentofu/opentofu/internal/backend"
	"github.com/opentofu/opentofu/internal/command/views"
	"github.com/opentofu/opentofu/internal/encryption"
	"github.com/opentofu/opentofu/internal/plugins"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/states/statefile"
	"github.com/opentofu/opentofu/internal/states/statemgr"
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

// After the second interrupt, the state of the steps that finished is
// saved before the operation ends, those that finished as they were
// cancelled included, and nothing writes the state file after: a filesystem state is truncated before it's written, so a write
// cut off by the process exiting would leave it empty.
func TestApply_interruptTwiceSavesFinishedSteps(t *testing.T) {
	b := TestLocal(t)
	mock := TestLocalProvider(t, b, "test", applyFixtureSchema())
	var slow sync.WaitGroup // every slow step started
	slow.Add(4)
	p := ctxProvider{MockProvider: mock, apply: func(ctx context.Context, req providers.ApplyResourceChangeRequest) (resp providers.ApplyResourceChangeResponse) {
		if req.PlannedState.GetAttr("ami").RawEquals(cty.StringVal("bar")) {
			slow.Done()
			<-ctx.Done()
			// The step was already done when it was cancelled: it reports
			// the change it made a moment later, as a closing session does.
			time.Sleep(50 * time.Millisecond)
		}
		return providers.ApplyResourceChangeResponse{NewState: cty.ObjectVal(map[string]cty.Value{"id": cty.StringVal("yes"), "ami": req.PlannedState.GetAttr("ami")})}
	}}
	b.ContextOpts.Plugins = plugins.NewLibrary(map[addrs.Provider]providers.Factory{
		addrs.NewDefaultProvider("test"): providers.FactoryFixed(p),
	}, nil)
	op, done := testOperationApply(t, "./testdata/apply-interrupt-many")
	op.AutoApprove = true
	run, err := b.Operation(context.Background(), op)
	if err != nil {
		t.Fatal(err)
	}
	slow.Wait()
	run.Stop()
	time.Sleep(100 * time.Millisecond)
	run.Cancel()
	<-run.Done()
	out := done(t).All()
	saved, err := os.ReadFile(b.StateOutPath)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if later, _ := os.ReadFile(b.StateOutPath); !bytes.Equal(saved, later) {
		t.Fatalf("the state file was written after the operation ended (%d bytes, then %d)", len(saved), len(later))
	}
	sf, err := statefile.Read(bytes.NewReader(saved), encryption.StateEncryptionDisabled())
	if err != nil {
		t.Fatalf("the state file doesn't read back: %v\n%s", err, out)
	}
	for name, want := range map[string]int{"test_instance.fast": 40, "test_instance.slow": 4} {
		if r := sf.State.RootModule().Resources[name]; r == nil || len(r.Instances) != want {
			t.Fatalf("the state doesn't hold the %d finished %s", want, name)
		}
	}
}

// await doesn't let opApply save the state while the Stop that opWait
// started is still in the StateHook's Stopping persist: its write would
// land after the final one, and the process may exit during it.
func TestStopWatchAwaitsSlowStoppingPersist(t *testing.T) {
	w := &conn3xStopWatch{stopped: make(chan struct{})}
	doneCh := make(chan struct{})
	close(doneCh)
	stopCtx, stop := context.WithCancel(context.Background())
	stop()
	var persisted atomic.Bool
	go func() {
		time.Sleep(300 * time.Millisecond) // a slow Stopping persist
		persisted.Store(true)
		w.Stopping()
	}()
	if !w.await(true, doneCh, stopCtx) || !persisted.Load() {
		t.Fatal("await returned before the Stopping persist finished")
	}
}

// A walk that outlives conn3xApplyGrace after a cancel isn't waited for
// further, and opApply doesn't save its state, as OpenTofu doesn't.
func TestStopWatchGivesUpOnSlowWalk(t *testing.T) {
	w := &conn3xStopWatch{stopped: make(chan struct{})}
	start := time.Now()
	if w.await(true, make(chan struct{}), context.Background()) {
		t.Fatal("await reported a walk that never ended as done")
	}
	if took := time.Since(start); took < conn3xApplyGrace || took > conn3xApplyGrace+time.Second {
		t.Fatalf("await gave up after %s, not %s", took, conn3xApplyGrace)
	}
}

// persistFails is a state manager whose PersistState fails once fail is
// set.
type persistFails struct {
	statemgr.Full
	fail atomic.Bool
}

func (s *persistFails) PersistState(ctx context.Context, schemas *tofu.Schemas) error {
	if s.fail.Load() {
		return errors.New("disk full")
	}
	return s.Full.PersistState(ctx, schemas)
}

// If the state can't be persisted after the second interrupt, the stop
// watch doesn't report it saved, so the message RunOperation prints keeps
// the warning (#2363).
func TestApply_interruptTwiceWarnsWhenPersistFails(t *testing.T) {
	b := TestLocal(t)
	mock := TestLocalProvider(t, b, "test", applyFixtureSchema())
	var slow sync.WaitGroup
	slow.Add(4)
	p := ctxProvider{MockProvider: mock, apply: func(ctx context.Context, req providers.ApplyResourceChangeRequest) (resp providers.ApplyResourceChangeResponse) {
		if req.PlannedState.GetAttr("ami").RawEquals(cty.StringVal("bar")) {
			slow.Done()
			<-ctx.Done()
			resp.Diagnostics = resp.Diagnostics.Append(errors.New("killed"))
			return resp
		}
		return providers.ApplyResourceChangeResponse{NewState: cty.ObjectVal(map[string]cty.Value{"id": cty.StringVal("yes"), "ami": req.PlannedState.GetAttr("ami")})}
	}}
	b.ContextOpts.Plugins = plugins.NewLibrary(map[addrs.Provider]providers.Factory{
		addrs.NewDefaultProvider("test"): providers.FactoryFixed(p),
	}, nil)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Dir(b.StatePath)) // errored.tfstate lands here
	op, done := testOperationApply(t, wd+"/testdata/apply-interrupt-many")
	op.AutoApprove = true
	sm, err := b.StateMgr(context.Background(), op.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	fs := &persistFails{Full: sm}
	b.states[op.Workspace] = fs
	run, err := b.Operation(context.Background(), op)
	if err != nil {
		t.Fatal(err)
	}
	slow.Wait()
	fs.fail.Store(true)
	run.Stop()
	time.Sleep(100 * time.Millisecond)
	run.Cancel()
	<-run.Done()
	views.Conn3xFatalInterrupt(op.View, op.Hooks)
	out := strings.Join(strings.Fields(done(t).All()), " ")
	if !strings.Contains(out, "Error saving state: disk full") {
		t.Fatalf("the final persist didn't fail:\n%s", out)
	}
	if !strings.Contains(out, "data loss may have occurred") || strings.Contains(out, "finished steps are saved to state") {
		t.Errorf("no warning when the state couldn't be saved:\n%s", out)
	}
}
