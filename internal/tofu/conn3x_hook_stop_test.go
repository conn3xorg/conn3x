// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package tofu

import (
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/addrs"
	"github.com/opentofu/opentofu/internal/plans"
	"github.com/opentofu/opentofu/internal/states"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

// A step the interrupt keeps from starting says so, by name, under
// OpenTofu's usual "execution halted" (#2338).
func TestStopHookNamesStepNotStarted(t *testing.T) {
	h := new(stopHook)
	addr := addrs.RootModuleInstance.ResourceInstance(addrs.ManagedResourceMode, "conn3x_command", "web", addrs.NoKey)
	if action, err := h.PreApply(addr, states.CurrentGen, plans.Create, cty.NilVal, cty.NilVal); action != HookActionContinue || err != nil {
		t.Fatalf("before Stop: %v, %v", action, err)
	}
	h.Stop()
	action, err := h.PreApply(addr, states.CurrentGen, plans.Create, cty.NilVal, cty.NilVal)
	if action != HookActionHalt {
		t.Fatalf("after Stop: %v", action)
	}
	diags := tfdiags.Diagnostics{}.Append(err)
	desc := diags[0].Description()
	if desc.Summary != "execution halted" || !strings.Contains(desc.Detail, "conn3x_command.web was not started, because the run was interrupted") {
		t.Fatalf("got %q: %q", desc.Summary, desc.Detail)
	}
}
