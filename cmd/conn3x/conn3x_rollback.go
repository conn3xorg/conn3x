// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/opentofu/opentofu/internal/addrs"
	"github.com/opentofu/opentofu/internal/command"
	"github.com/opentofu/opentofu/internal/conn3x/provider"
	"github.com/opentofu/opentofu/internal/conn3x/termsafe"
	"github.com/opentofu/opentofu/internal/states"
)

const rollbackStillAsks = "The circuit still asks for the new content, so the next conn3x apply writes it again. To undo the change for good, revert it in the circuit too: git revert, then conn3x apply."

func rollbackCommand() command.Command {
	var addr string
	var force, asJSON bool
	cmd := command.Command{
		Name:  "rollback",
		Short: "Put back the copy a step's backup made of its file",
		Long: `Copies a step's backup_file back over its file, with the copy's mode and owner, the way an apply writes a file. It works on the file, template, line, block, ini and replace steps that have backup = true, and is for when a change has broken a host and an apply is too slow, or can't log in:

  conn3x rollback 'conn3x_line.web__sshd["web1"]'

The step comes from the state, and so does how to reach its host. The file as it is goes into a copy beside it first, as backup = true does.

Rollback refuses a step that isn't one of those, a step with no backup_file, and a file that has changed since the apply that made the copy: putting the copy back would lose that change too. -force puts it back anyway.

Handlers don't run. Rollback names the ones that watch the step, and what to run on the host.

The circuit still asks for the new content, so the next conn3x apply writes it again. To undo the change for good, revert it in the circuit too: git revert, then conn3x apply.

Exits 0 when the copy is back, and 1 otherwise.`,
		GroupID: command.OtherCommandGroup.ID,
	}
	cmd.CommandLine.PositionalArg(&addr, "ADDRESS", false)
	cmd.CommandLine.BoolVar(&force, "force", false, "Put the copy back even if the file has changed since the apply that made it.")
	cmd.CommandLine.BoolVar(&asJSON, "json", false, "Print the result as one JSON object.")
	cmd.UsageOverride.Usage = "conn3x [global options] rollback [-force] [-json] ADDRESS"
	cmd.Run = func(m command.Meta) int {
		ctx := m.CommandContext()
		st, err := readState(ctx, &m)
		if err != nil {
			fmt.Fprintf(stderr, "Error: reading the state: %s\n", termsafe.Escape(err.Error()))
			return 1
		}
		return runRollback(ctx, st, addr, force, asJSON, provider.Rollback, stdout, stderr)
	}
	return cmd
}

// readState reads the current workspace's state, as state pull does.
func readState(ctx context.Context, m *command.Meta) (*states.State, error) {
	enc, diags := m.Encryption(ctx)
	if diags.HasErrors() {
		return nil, diags.Err()
	}
	b, diags := m.Backend(ctx, nil, enc.State())
	if diags.HasErrors() {
		return nil, diags.Err()
	}
	ws, err := m.Workspace(ctx)
	if err != nil {
		return nil, err
	}
	mgr, err := b.StateMgr(ctx, ws)
	if err != nil {
		return nil, err
	}
	if err := mgr.RefreshState(ctx); err != nil {
		return nil, err
	}
	if st := mgr.State(); st != nil {
		return st, nil
	}
	return states.NewState(), nil
}

type rollbackFunc func(ctx context.Context, typeName string, version uint64, attrs []byte, force bool) (provider.RolledBack, error)

// rollbackResult is what -json prints.
type rollbackResult struct {
	Address    string            `json:"address"`
	Status     string            `json:"status"` // "rolled_back" or "failed"
	Error      string            `json:"error,omitempty"`
	Path       string            `json:"path,omitempty"`
	BackupFile string            `json:"backup_file,omitempty"`
	SavedCopy  string            `json:"saved_copy,omitempty"`
	Handlers   []rollbackHandler `json:"handlers,omitempty"`
	Note       string            `json:"note,omitempty"`
}

type rollbackHandler struct {
	Address string `json:"address"`
	Run     string `json:"run"`
}

func runRollback(ctx context.Context, st *states.State, raw string, force, asJSON bool, rollback rollbackFunc, out, errOut io.Writer) int {
	res := rollbackResult{Address: raw, Status: "failed"}
	err := func() error {
		addr, diags := addrs.ParseAbsResourceInstanceStr(raw)
		if diags.HasErrors() {
			return fmt.Errorf("%q isn't a resource instance address, such as 'conn3x_line.web__sshd[\"web1\"]'", raw)
		}
		is := st.ResourceInstance(addr)
		if is == nil || !is.HasCurrent() {
			return fmt.Errorf("%s isn't in the state; conn3x state list shows what is", raw)
		}
		if !slices.Contains(provider.RollbackTypes, addr.Resource.Resource.Type) {
			return fmt.Errorf("%s isn't a file, template, line, block, ini or replace step, so it has no backup to put back", raw)
		}
		rb, err := rollback(ctx, addr.Resource.Resource.Type, is.Current.SchemaVersion, is.Current.AttrsJSON, force)
		if errors.Is(err, provider.ErrChangedSinceApply) {
			return fmt.Errorf("%s: the file has %s, and putting the copy back would lose that change too. Run conn3x drift to see it, or rollback -force to put the copy back anyway; the file as it is will be kept beside it", raw, err)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", raw, err)
		}
		res.Status, res.Path, res.BackupFile, res.SavedCopy = "rolled_back", rb.Path, rb.Backup, rb.Saved
		res.Handlers = rollbackHandlers(st, addr, is)
		res.Note = rollbackStillAsks
		return nil
	}()
	if err != nil {
		res.Error = err.Error()
	}
	if asJSON {
		line, _ := json.Marshal(res)
		fmt.Fprintln(out, string(line))
	} else {
		res.write(out, errOut)
	}
	if err != nil {
		return 1
	}
	return 0
}

// write prints the result for people. Paths and addresses come from the
// state and the host, so control characters are written out as escapes.
func (r rollbackResult) write(out, errOut io.Writer) {
	if r.Status != "rolled_back" {
		fmt.Fprintf(errOut, "Error: %s\n", termsafe.Escape(r.Error))
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Put %s back from %s.\n", r.Path, r.BackupFile)
	if r.SavedCopy != "" {
		fmt.Fprintf(&b, "The file as it was is in %s.\n", r.SavedCopy)
	}
	if len(r.Handlers) > 0 {
		fmt.Fprintln(&b, "\nRollback doesn't run handlers. These watch the step; run them on the host:")
		for _, h := range r.Handlers {
			fmt.Fprintf(&b, "  %s: %s\n", h.Address, h.Run)
		}
	}
	fmt.Fprintf(&b, "\n%s\n", r.Note)
	_, _ = io.WriteString(out, termsafe.Escape(b.String()))
}

// rollbackHandlers are the handlers on the step's host that watch it.
func rollbackHandlers(st *states.State, addr addrs.AbsResourceInstance, step *states.ResourceInstance) []rollbackHandler {
	host := sshHost(step.Current.AttrsJSON)
	watched := addr.ContainingResource().Config()
	var found []rollbackHandler
	for _, mod := range st.Modules {
		for _, rs := range mod.Resources {
			typ := rs.Addr.Resource.Type
			if typ != "conn3x_service_action" && typ != "conn3x_command_action" {
				continue
			}
			for key, is := range rs.Instances {
				if !is.HasCurrent() || sshHost(is.Current.AttrsJSON) != host || !slices.ContainsFunc(is.Current.Dependencies, watched.Equal) {
					continue
				}
				found = append(found, rollbackHandler{Address: rs.Addr.Instance(key).String(), Run: handlerRun(typ, is.Current.AttrsJSON, rs.Addr.Instance(key).String())})
			}
		}
	}
	slices.SortFunc(found, func(a, b rollbackHandler) int { return strings.Compare(a.Address, b.Address) })
	return found
}

// sshHost is the host a step's ssh block reaches.
func sshHost(attrs []byte) string {
	var v struct {
		SSH struct {
			Host string `json:"host"`
		} `json:"ssh"`
	}
	_ = json.Unmarshal(attrs, &v)
	return v.SSH.Host
}

// handlerRun says what to run on the host for a handler. A command
// handler's command can hold a secret, so it isn't printed.
func handlerRun(typ string, attrs []byte, addr string) string {
	if typ == "conn3x_command_action" {
		return "its command, which conn3x state show '" + addr + "' shows"
	}
	var v struct {
		Name   string `json:"name"`
		Action string `json:"action"`
	}
	_ = json.Unmarshal(attrs, &v)
	if v.Action == "" {
		v.Action = "restart"
	}
	return strings.TrimSpace("sudo systemctl " + v.Action + " " + v.Name)
}
