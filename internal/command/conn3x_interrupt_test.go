// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package command

import (
	"context"
	"errors"
	"path"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/backend"
	"github.com/opentofu/opentofu/internal/command/arguments"
	testing_command "github.com/opentofu/opentofu/internal/command/testing"
	"github.com/opentofu/opentofu/internal/command/views"
	"github.com/opentofu/opentofu/internal/command/workdir"
	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/terminal"
	"github.com/opentofu/opentofu/internal/tofu"
)

const (
	conn3xSavedMsg = "finished steps are saved to state"
	conn3xLossMsg  = "data loss may have occurred"
)

// unwrap undoes the human view's word wrapping.
func unwrap(s string) string { return strings.Join(strings.Fields(s), " ") }

// ctxApplyProvider is a mock provider whose apply sees the context
// OpenTofu passes it, which tofu.MockProvider's ApplyResourceChangeFn
// doesn't.
type ctxApplyProvider struct {
	*tofu.MockProvider
	apply func(context.Context, providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse
}

func (p ctxApplyProvider) ApplyResourceChange(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	return p.apply(ctx, req)
}

// interruptTwice applies testdata/apply-shutdown, where bar needs foo.
// foo finishes at once; once bar has started, two interrupts arrive back
// to back and bar runs slow(ctx). It returns the output and the state.
func interruptTwice(t *testing.T, args []string, slow func(context.Context)) (string, string) {
	td := t.TempDir()
	testCopyDir(t, testFixturePath("apply-shutdown"), td)
	t.Chdir(td)
	statePath := testTempFile(t)

	p := testProvider()
	p.GetProviderSchemaResponse = &providers.GetProviderSchemaResponse{
		ResourceTypes: map[string]providers.Schema{
			"test_instance": {Block: &configschema.Block{
				Attributes: map[string]*configschema.Attribute{"ami": {Type: cty.String, Optional: true}},
			}},
		},
	}
	shutdownCh := make(chan struct{})
	var calls atomic.Int32
	cp := ctxApplyProvider{MockProvider: p, apply: func(ctx context.Context, req providers.ApplyResourceChangeRequest) (resp providers.ApplyResourceChangeResponse) {
		if calls.Add(1) == 2 { // bar
			close(shutdownCh) // both interrupts at once
			slow(ctx)
			resp.Diagnostics = resp.Diagnostics.Append(errors.New("killed"))
			return resp
		}
		resp.NewState = req.PlannedState
		return resp
	}}

	view, done := testView(t)
	meta := Meta{
		WorkingDir:       workdir.NewDir("."),
		testingOverrides: metaOverridesForProvider(cp),
		View:             view,
		ShutdownCh:       shutdownCh,
	}
	if code := RunCommander(t, ApplyCommander(), meta, append([]string{"-state", statePath, "-auto-approve"}, args...)); code != 1 {
		t.Fatalf("apply exited %d, want 1", code)
	}
	return unwrap(done(t).All()), testStateRead(t, statePath).String()
}

// After two interrupts the running step is cancelled, the finished one is
// saved, and the message says so, in both views (#2363).
func TestApply_interruptTwiceReportsSavedState(t *testing.T) {
	for name, args := range map[string][]string{"human": nil, "json": {"-json"}} {
		t.Run(name, func(t *testing.T) {
			out, state := interruptTwice(t, args, func(ctx context.Context) { <-ctx.Done() })
			if !strings.Contains(out, conn3xSavedMsg) || strings.Contains(out, conn3xLossMsg) {
				t.Errorf("wrong message after two interrupts:\n%s", out)
			}
			if !strings.Contains(state, "test_instance.foo") || strings.Contains(state, "test_instance.bar") {
				t.Errorf("state doesn't hold just the finished step:\n%s", state)
			}
		})
	}
}

// A step that ignores the cancel outlives await's grace, so the state
// isn't saved at the end, and the warning stays.
func TestApply_interruptTwiceWarnsWhenNotSaved(t *testing.T) {
	stuck := make(chan struct{})
	t.Cleanup(func() { close(stuck) })
	out, _ := interruptTwice(t, nil, func(context.Context) { <-stuck })
	if !strings.Contains(out, conn3xLossMsg) || strings.Contains(out, conn3xSavedMsg) {
		t.Errorf("no warning when the state wasn't saved:\n%s", out)
	}
}

// An operation RunOperation stopped waiting for, or one whose stop watch
// didn't save, keeps the warning; only a saved one claims the state.
func TestConn3xFatalInterruptChoice(t *testing.T) {
	type hook struct {
		tofu.NilHook
		savedHook
	}
	saved := &hook{savedHook: true}
	for name, tc := range map[string]struct {
		hooks []tofu.Hook
		done  bool
		want  string
	}{
		"saved":       {[]tofu.Hook{&tofu.NilHook{}, saved}, true, conn3xSavedMsg},
		"not saved":   {[]tofu.Hook{&hook{}}, true, conn3xLossMsg},
		"no watch":    {nil, true, conn3xLossMsg},
		"still going": {[]tofu.Hook{saved}, false, conn3xLossMsg},
	} {
		t.Run(name, func(t *testing.T) {
			streams, done := terminal.StreamsForTesting(t)
			opReq := &backend.Operation{Hooks: tc.hooks, View: views.NewOperation(arguments.ViewHuman, views.NewView(streams))}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.done {
				cancel()
			}
			conn3xFatalInterrupt(opReq, &backend.RunningOperation{Context: ctx})
			if out := unwrap(done(t).All()); !strings.Contains(out, tc.want) {
				t.Errorf("want %q, got:\n%s", tc.want, out)
			}
		})
	}
}

type savedHook bool

func (h savedHook) Conn3xStateSaved() bool { return bool(h) }

// `conn3x test` has its own interrupt path, and keeps OpenTofu's message.
func TestTest_DoubleInterruptKeepsWarning(t *testing.T) {
	td := t.TempDir()
	testCopyDir(t, testFixturePath(path.Join("test", "with_double_interrupt")), td)
	t.Chdir(td)
	provider := testing_command.NewProvider(nil)
	view, done := testView(t)
	interrupt := make(chan struct{})
	provider.Interrupt = interrupt
	c := &TestCommand{
		WorkingDir:       workdir.NewDir("."),
		testingOverrides: metaOverridesForProvider(provider.Provider),
		View:             view,
		ShutdownCh:       interrupt,
	}
	c.Run(nil)
	if out := unwrap(done(t).All()); !strings.Contains(out, conn3xLossMsg) || strings.Contains(out, conn3xSavedMsg) {
		t.Errorf("conn3x test's message changed:\n%s", out)
	}
}
