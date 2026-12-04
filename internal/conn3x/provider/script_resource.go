// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/opentofu/opentofu/internal/tfdiags"
	"log"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/configs/configschema"
	"github.com/opentofu/opentofu/internal/conn3x/modules/script"
	"github.com/opentofu/opentofu/internal/providers"
)

func scriptSchema() providers.Schema {
	return providers.Schema{Block: &configschema.Block{
		Description: "Experimental. A module you wrote yourself: a program in the circuit's directory, in any language the host runs, that reads and changes the host and speaks JSON on stdin and stdout. Conn3x copies it to the host and keeps the plan, state and drift.",
		Attributes: map[string]*configschema.Attribute{
			"id":             {Type: cty.String, Computed: true},
			"revision":       revisionAttr(),
			"program":        {Type: cty.String, Required: true, Description: "The program's contents. A script step sets it from source with file()."},
			"program_sha256": {Type: cty.String, Computed: true, Description: "The program's SHA-256, so editing it shows as a change."},
			"interpreter":    {Type: cty.List(cty.String), Optional: true, Description: "Runs the program with these first, such as [\"python3\"]. Unset runs it directly, by its #! line."},
			"args":           {Type: cty.String, Optional: true, Description: "The arguments, as JSON. A script step sets it from args with jsonencode()."},
			"args_wo":        {Type: cty.String, Optional: true, WriteOnly: true, Description: "Arguments kept out of plan and state, as JSON, such as a password. The program gets them in apply only."},
			"state":          {Type: cty.String, Computed: true, Description: "What the program's read returned, as JSON."},
			"changes":        {Type: cty.String, Computed: true, Description: "What the program's plan said would change, as JSON."},
			"on_remove":      {Type: cty.String, Optional: true, Computed: true, Description: "\"forget\" (default) leaves the host as it is when the step is removed; \"delete\" runs the program's remove."},
			"in_sync":        {Type: cty.Bool, Computed: true, Description: "Whether the program's plan found nothing to change."},
		},
		BlockTypes: map[string]*configschema.NestedBlock{"ssh": connectionBlock()},
	}}
}

func scriptFrom(v cty.Value) script.Script {
	s := script.Script{Program: []byte(v.GetAttr("program").AsString())}
	if a := v.GetAttr("args"); !a.IsNull() && a.IsKnown() {
		s.Args = json.RawMessage(a.AsString())
	}
	if a := v.GetAttr("args_wo"); !a.IsNull() && a.IsKnown() {
		s.ArgsWO = json.RawMessage(a.AsString())
	}
	if l := v.GetAttr("interpreter"); !l.IsNull() && l.IsKnown() {
		for _, e := range l.AsValueSlice() {
			s.Interpreter = append(s.Interpreter, e.AsString())
		}
	}
	return s
}

func validateScript(v cty.Value) error {
	if p := v.GetAttr("program"); p.IsNull() || !p.IsKnown() {
		return nil
	}
	return scriptFrom(v).Validate()
}

func planScript(req providers.PlanResourceChangeRequest) providers.PlanResourceChangeResponse {
	resp := planSynced(req, "script", nil, []string{"program", "interpreter", "args"})
	if resp.PlannedState.IsNull() {
		return resp
	}
	vals := resp.PlannedState.AsValueMap()
	if p := vals["program"]; p.IsKnown() && !p.IsNull() {
		vals["program_sha256"] = cty.StringVal(scriptFrom(resp.PlannedState).Sum())
	} else {
		vals["program_sha256"] = cty.UnknownVal(cty.String)
	}
	if s := vals["in_sync"]; !s.IsKnown() {
		vals["state"] = cty.UnknownVal(cty.String)
		vals["changes"] = cty.UnknownVal(cty.String)
	}
	resp.PlannedState = cty.ObjectVal(vals)
	return resp
}

// planScriptReads says in the plan what a script step's apply would change,
// as the program's own plan put it. A new step's planned state can't hold
// that, since the apply decides it, so before this its plan showed nothing
// but "known after apply" (#1770's spike). So it goes in a warning: for a
// new step, after asking the host, when it can be reached (one made in the
// same apply can't say); for one already there and out of sync, from what
// the refresh found. Asking the host uploads the program, as the refresh of
// an existing step already does.
func planScriptReads(ctx context.Context, req providers.PlanResourceChangeRequest, resp *providers.PlanResourceChangeResponse) {
	planned := resp.PlannedState
	if planned.IsNull() {
		return
	}
	var changes, host string
	switch {
	case req.PriorState.IsNull():
		if !req.ProposedNewState.IsWhollyKnown() {
			return
		}
		h, err := dialConnection(ctx, planned.GetAttr("ssh"))
		if err != nil {
			log.Printf("[DEBUG] conn3x: script: can't show the changes in the plan: %v", err)
			return
		}
		s := scriptFrom(planned)
		got, err := s.Call(ctx, h, "read", nil)
		if err != nil {
			resp.Diagnostics = resp.Diagnostics.Append(tfdiags.SimpleWarning(fmt.Sprintf("script on %s: its read failed, so the plan can't say what the apply changes: %v", h.host, err)))
			return
		}
		plan, err := s.Call(ctx, h, "plan", got.State)
		if err != nil {
			resp.Diagnostics = resp.Diagnostics.Append(tfdiags.SimpleWarning(fmt.Sprintf("script on %s: its plan failed, so the plan can't say what the apply changes: %v", h.host, err)))
			return
		}
		if *plan.InSync {
			resp.Diagnostics = resp.Diagnostics.Append(tfdiags.SimpleWarning(fmt.Sprintf("script on %s: the program's plan says the host is already in line; the apply runs it once to take over", h.host)))
			return
		}
		changes, host = string(orEmptyList(plan.Changes)), h.host
	default:
		if s := req.PriorState.GetAttr("in_sync"); s.IsNull() || !s.IsKnown() || s.True() {
			return
		}
		c := req.PriorState.GetAttr("changes")
		if c.IsNull() || !c.IsKnown() {
			return
		}
		changes, host = c.AsString(), hostPort(req.PriorState.GetAttr("ssh"))
	}
	resp.Diagnostics = resp.Diagnostics.Append(tfdiags.SimpleWarning(fmt.Sprintf("script on %s: the apply changes, as the program's plan says:\n  %s", host, changes)))
}

// readScript runs the program's read, then its plan against the result,
// so the plan shows what it would change and drift shows as out of sync.
func readScript(ctx context.Context, req providers.ReadResourceRequest) providers.ReadResourceResponse {
	return readPathResource(ctx, req, func(ctx context.Context, h *hostConn, prior cty.Value) (cty.Value, error) {
		s := scriptFrom(prior)
		got, err := s.Call(ctx, h, "read", stateOf(prior))
		if err != nil {
			return cty.NilVal, err
		}
		plan, err := s.Call(ctx, h, "plan", got.State)
		if err != nil {
			return cty.NilVal, err
		}
		vals := prior.AsValueMap()
		vals["state"] = cty.StringVal(string(orNull(got.State)))
		vals["changes"] = cty.StringVal(string(orEmptyList(plan.Changes)))
		vals["in_sync"] = cty.BoolVal(*plan.InSync)
		return cty.ObjectVal(vals), nil
	})
}

func applyScript(ctx context.Context, req providers.ApplyResourceChangeRequest) providers.ApplyResourceChangeResponse {
	return applyPathResource(ctx, req,
		func(ctx context.Context, h *hostConn, planned cty.Value) (cty.Value, error) {
			// The write-only arguments are in the config, not the plan.
			s := scriptFrom(planned)
			if !req.Config.IsNull() {
				if a := req.Config.GetAttr("args_wo"); !a.IsNull() && a.IsKnown() {
					s.ArgsWO = json.RawMessage(a.AsString())
				}
			}
			var prior json.RawMessage
			if !req.PriorState.IsNull() {
				prior = stateOf(req.PriorState)
			}
			got, err := s.Call(ctx, h, "apply", prior)
			if err != nil {
				return cty.NilVal, fmt.Errorf("script: %w", err)
			}
			vals := planned.AsValueMap()
			vals["args_wo"] = cty.NullVal(cty.String)
			vals["state"] = cty.StringVal(string(orNull(got.State)))
			vals["changes"] = cty.StringVal("[]")
			vals["in_sync"] = cty.True
			return cty.ObjectVal(vals), nil
		},
		func(ctx context.Context, h *hostConn, prior cty.Value) error {
			_, err := scriptFrom(prior).Call(ctx, h, "remove", stateOf(prior))
			return err
		})
}

func stateOf(v cty.Value) json.RawMessage {
	if s := v.GetAttr("state"); !s.IsNull() && s.IsKnown() && s.AsString() != "" {
		return json.RawMessage(s.AsString())
	}
	return nil
}

func orNull(m json.RawMessage) json.RawMessage {
	if len(m) == 0 {
		return json.RawMessage("null")
	}
	return m
}

func orEmptyList(m json.RawMessage) json.RawMessage {
	if len(m) == 0 {
		return json.RawMessage("[]")
	}
	return m
}
