// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules"
	"github.com/opentofu/opentofu/internal/conn3x/modules/command"
	"github.com/opentofu/opentofu/internal/providers"
	"github.com/opentofu/opentofu/internal/tfdiags"
)

// conn3x_command_action runs a command whenever its triggers change. A
// circuit's handler with a command block lowers to it, as one with a
// service block lowers to conn3x_service_action, and it plans the same way:
// only its triggers firing run it, so editing the command waits for the
// next change it watches.

func commandActionSchema() providers.Schema {
	return providers.Schema{
		Block: &configschema.Block{
			Description: "Runs a shell command when its triggers change: what a handler with a command block becomes.",
			Attributes: map[string]*configschema.Attribute{
				"id":       {Type: cty.String, Computed: true},
				"revision": revisionAttr(),
				"command":  {Type: cty.String, Required: true, Description: "Shell command, run with /bin/sh, as a command step's is."},
				"user":     {Type: cty.String, Optional: true, Description: "Run the command, with its environment, as this user, through runuser, which needs root: set become in the ssh block, unless the login is this user."},
				"environment": {
					Type: cty.Map(cty.String), Optional: true,
					Description: "Variables exported before command runs, such as { PREFIX = \"/usr/local\" }.",
				},
				"triggers": {Type: cty.DynamicPseudoType, Optional: true, Description: "Any value; the command runs again whenever it changes."},
				"handler":  handlerAttr(),
				"runs":     runsAttr(),
			},
			BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
		},
	}
}

func validateCommandAction(cfg cty.Value) tfdiags.Diagnostics {
	if cfg.IsNull() {
		return nil
	}
	return validateRun(cfg)
}

func planCommandAction(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	var resp providers.PlanResourceChangeResponse
	if req.ProposedNewState.IsNull() {
		resp.PlannedState = req.ProposedNewState
		return resp
	}
	vals := req.ProposedNewState.AsValueMap()
	vals["id"] = planID(req, "command-action")
	vals["handler"] = cty.NullVal(cty.String) // write-only
	resp.PlannedPrivate = handlerPrivate(req.Config)
	resp.PlannedState = cty.ObjectVal(vals)
	resp.RequiresReplace = replaceOnTriggers(req.Config, req.PriorState, vals["triggers"])
	return resp
}

// applyCommandAction runs the command as actionRuns says. A failure fails
// the apply with what the command printed; see applyStep for what state
// keeps then.
func applyCommandAction(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	resp := providers.ApplyResourceChangeResponse{NewState: req.PlannedState}
	if !actionRuns(req) {
		return resp
	}
	host, err := dialForApply(ctx, req.PlannedState.GetAttr("ssh"))
	if err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(attrError("ssh", err.Error()))
		return resp
	}
	script := commandExports(req.PlannedState) + req.PlannedState.GetAttr("command").AsString()
	if u := stringOr(req.PlannedState.GetAttr("user"), ""); u != "" {
		script = modules.AsUser(u, script)
	}
	if _, err := command.Run(ctx, host, script); err != nil {
		resp.Diagnostics = resp.Diagnostics.Append(err)
	}
	return resp
}
