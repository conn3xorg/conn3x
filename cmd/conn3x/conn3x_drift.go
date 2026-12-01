// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/opentofu/opentofu/internal/command"
	"github.com/opentofu/opentofu/internal/command/arguments"
	"github.com/opentofu/opentofu/internal/conn3x/provider"
	runreport "github.com/opentofu/opentofu/internal/conn3x/report"
	"github.com/opentofu/opentofu/internal/conn3x/termsafe"
)

// driftCommand reports what changed outside Conn3x since the last apply,
// split into the cloud resources and the host steps. It runs a refresh-only
// plan and exits 2 when anything drifted, like plan -detailed-exitcode. Cloud
// APIs also change values nobody set, such as a table's row count, so a cloud
// resource only counts when a normal plan would change it back.
func driftCommand() command.Command {
	cmd := command.Command{
		Name:  "drift",
		Short: "Report what changed outside Conn3x, in the cloud and on hosts",
		Long: `Reads every resource and host step again and reports what no longer matches the last apply, grouped into cloud resources and host steps. Nothing is changed.

A cloud resource whose changes your config wouldn't undo, such as a table's row count, is listed but isn't drift.

With -limit, only the matching hosts' steps are read, as with plan -limit: conn3x drift -limit==web3 checks web3's steps and nothing else. Cloud resources aren't read either, so run drift without -limit to check them.

Exits 0 when nothing drifted, 2 when something did, and 1 on errors. It takes the same options as plan, except -json: for machine-readable drift, run plan -refresh-only -json.`,
		GroupID: command.MainCommandGroup.ID,
	}
	// Declaring plan's options lets the CLI accept them; the refresh-only
	// plan run below parses them for real.
	view := arguments.BindPlan(&cmd.CommandLine).View
	var reportPath, limit string
	cmd.CommandLine.StringVar(&reportPath, "report", "", reportFlagHelp).SetDisplay("=run.json")
	// The plan below takes -limit itself; declaring it here lets drift accept it.
	cmd.CommandLine.StringVar(&limit, "limit", "", "Check only the steps of the hosts that match, as plan's -limit does. Cloud resources aren't read, so run drift without -limit to check them.").SetDisplay("=hosts")
	cmd.Run = func(m command.Meta) int {
		if view.ViewType == arguments.ViewJSON {
			fmt.Fprintln(stderr, "Error: drift has no -json output. For machine-readable drift, run conn3x plan -refresh-only -json.")
			return 1
		}
		// -chdir has already moved conn3x; the plan starts where conn3x did
		// and applies the same -chdir itself.
		started := time.Now()
		code, rep := runDrift(withoutReport(os.Args[1:]), m.WorkingDir.OriginalWorkingDir(), stdout, stderr)
		if reportPath != "" && rep != nil {
			if err := writeReport(reportPath, driftToReport(*rep, code, started)); err != nil {
				fmt.Fprintf(stderr, "Error: writing the report: %s\n", err)
				return 1
			}
		}
		return code
	}
	return cmd
}

// driftPlanArgs turns the drift command line into its refresh-only plan.
func driftPlanArgs(args []string) []string {
	out := make([]string, 0, len(args)+3)
	for i, a := range args {
		if a == "drift" {
			out = append(out, "plan", "-refresh-only", "-detailed-exitcode", "-json")
			return append(out, args[i+1:]...)
		}
		out = append(out, a)
	}
	return out
}

// driftPlan is the refresh-only plan, run from dir with the drift arguments.
func driftPlan(self, dir string, args []string) *exec.Cmd {
	plan := exec.Command(self, driftPlanArgs(args)...)
	plan.Dir = dir
	return plan
}

// driftConfirmPlan is the normal plan that says which drifted cloud resources
// the config would change back.
func driftConfirmPlan(self, dir string, args []string) *exec.Cmd {
	planArgs := driftPlanArgs(args)
	planArgs = slices.DeleteFunc(planArgs, func(a string) bool {
		return a == "-refresh-only" || a == "-detailed-exitcode"
	})
	plan := exec.Command(self, planArgs...)
	plan.Dir = dir
	return plan
}

// runPlan runs a plan and collects its JSON stream.
func runPlan(plan *exec.Cmd, errOut io.Writer) (driftReport, int, error) {
	plan.Stderr = errOut
	pipe, err := plan.StdoutPipe()
	if err == nil {
		err = plan.Start()
	}
	if err != nil {
		return driftReport{}, 1, fmt.Errorf("running the plan: %w", err)
	}
	r, readErr := readDrift(pipe)
	code := 0
	if err := plan.Wait(); err != nil {
		code = 1
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		}
	}
	var long runreport.LongLines
	if errors.As(readErr, &long) {
		return r, 1, fmt.Errorf("%w. One of them could have been a drifted resource or an error, so drift can't say what changed; a very large output value or error message is the usual cause", readErr)
	}
	if readErr != nil {
		return r, 1, fmt.Errorf("reading the plan: %w", readErr)
	}
	// The plan exits 2 for a handler's runs alone, which isn't drift (#1596).
	if code == 2 && r.actionRuns && len(r.cloud)+len(r.hosts) == 0 && !r.outputsChanged {
		code = 0
	}
	return r, code, nil
}

func runDrift(args []string, dir string, out, errOut io.Writer) (int, *driftReport) {
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintf(errOut, "Error: finding the conn3x binary: %s\n", err)
		return 1, nil
	}
	r, planCode, err := runPlan(driftPlan(self, dir, args), errOut)
	if err != nil {
		fmt.Fprintf(errOut, "Error: %s\n", err)
		return 1, nil
	}
	if len(r.changedCloud) > 0 && planCode != 1 && len(r.errors) == 0 {
		confirm, confirmCode, err := runPlan(driftConfirmPlan(self, dir, args), errOut)
		if err != nil {
			fmt.Fprintf(errOut, "Error: %s\n", err)
			return 1, nil
		}
		if confirmCode == 1 || len(confirm.errors) > 0 {
			r.errors = append(r.errors, confirm.errors...)
			return reportDrift(r, 1, out), &r
		}
		r, planCode = r.confirmed(confirm.planned, planCode)
	}
	return reportDrift(r, planCode, out), &r
}

// reportDrift writes the report for a finished plan and returns the exit code.
func reportDrift(r driftReport, planCode int, out io.Writer) int {
	code := driftExit(r, planCode)
	if code == 1 && len(r.errors) == 0 {
		return 1 // the plan failed before reporting; it said why on stderr
	}
	// plan -detailed-exitcode also exits 2 when only outputs changed.
	r.outputsOnly = planCode == 2 && len(r.cloud)+len(r.hosts) == 0 && len(r.errors) == 0
	r.write(out)
	return code
}

// driftExit is 0 for no drift, 2 for drift and 1 for errors.
func driftExit(r driftReport, planCode int) int {
	switch {
	case len(r.errors) > 0 || planCode == 1:
		return 1
	case len(r.cloud)+len(r.hosts) > 0 || planCode == 2:
		return 2
	}
	return 0
}

// actionTypes are the handler resources, whose refresh changes only runs.
var actionTypes = map[string]bool{"conn3x_service_action": true, "conn3x_command_action": true}

type driftReport struct {
	cloud, hosts, errors []string
	outputsOnly          bool
	// actionRuns is set when the refresh reset a handler's runs, and
	// outputsChanged when an output changed.
	actionRuns, outputsChanged bool
	// changedCloud holds the addresses in cloud reported as changed rather
	// than gone; notes holds those the config wouldn't change back.
	changedCloud []string
	notes        []string
	// planned holds the addresses a normal plan would change.
	planned []string
}

// confirmed moves the changed cloud resources a normal plan leaves alone from
// drift to notes.
//
// shortcut: planCode goes to 0 when nothing is left, which also hides an output
// that changed alongside; upgrade if someone alerts on outputs alone.
func (r driftReport) confirmed(planned []string, planCode int) (driftReport, int) {
	var kept []string
	for _, line := range r.cloud {
		addr := strings.TrimSuffix(strings.TrimPrefix(line, "  ~ "), "  changed")
		if !slices.Contains(r.changedCloud, addr) || slices.Contains(planned, addr) {
			kept = append(kept, line)
			continue
		}
		r.notes = append(r.notes, "  "+addr)
	}
	r.cloud = kept
	if len(r.cloud)+len(r.hosts) == 0 {
		planCode = 0
	}
	return r, planCode
}

// readDrift collects the drifted resources and errors from plan -json.
func readDrift(r io.Reader) (driftReport, error) {
	var rep driftReport
	err := runreport.EachLine(r, func(line []byte) {
		var msg struct {
			Type   string `json:"type"`
			Change struct {
				Resource struct {
					Addr string `json:"addr"`
					Type string `json:"resource_type"`
				} `json:"resource"`
				Action string `json:"action"`
			} `json:"change"`
			Outputs map[string]struct {
				Action string `json:"action"`
			} `json:"outputs"`
			Diagnostic struct {
				Severity, Summary, Detail string
			} `json:"diagnostic"`
		}
		if json.Unmarshal(line, &msg) != nil {
			return
		}
		switch msg.Type {
		case "resource_drift":
			// A handler has nothing on the host to drift. All a refresh
			// changes on one is runs, back to false after an apply ran it.
			if actionTypes[msg.Change.Resource.Type] {
				rep.actionRuns = true
				return
			}
			line := "  ~ " + msg.Change.Resource.Addr + "  changed"
			if msg.Change.Action == "delete" {
				line = "  - " + msg.Change.Resource.Addr + "  gone"
			}
			if strings.HasPrefix(msg.Change.Resource.Type, "conn3x_") {
				rep.hosts = append(rep.hosts, line)
			} else {
				rep.cloud = append(rep.cloud, line)
				if msg.Change.Action != "delete" {
					rep.changedCloud = append(rep.changedCloud, msg.Change.Resource.Addr)
				}
			}
		case "outputs":
			for _, o := range msg.Outputs {
				if o.Action != "noop" {
					rep.outputsChanged = true
				}
			}
		case "planned_change":
			if slices.Contains([]string{"update", "replace", "delete"}, msg.Change.Action) {
				rep.planned = append(rep.planned, msg.Change.Resource.Addr)
			}
		case "diagnostic":
			// A host the refresh couldn't reach is only a warning to plan,
			// but drift can't report it as unchanged.
			if msg.Diagnostic.Severity == "error" || msg.Diagnostic.Summary == provider.UnreachableSummary {
				e := "Error: " + msg.Diagnostic.Summary
				if msg.Diagnostic.Detail != "" {
					e += "\n  " + strings.ReplaceAll(msg.Diagnostic.Detail, "\n", "\n  ")
				}
				// Every step on a host that's down says the same thing.
				if !slices.Contains(rep.errors, e) {
					rep.errors = append(rep.errors, e)
				}
			}
		}
	})
	// A line that was passed over could have been a drifted resource or an
	// error, so the result can't be trusted.
	return rep, err
}

// write prints the report. The addresses and errors in it carry text from
// hosts and circuits, so control characters are written out as escapes.
func (r driftReport) write(out io.Writer) {
	var b strings.Builder
	defer func() { _, _ = io.WriteString(out, termsafe.Escape(b.String())) }()
	w := &b
	n := len(r.cloud) + len(r.hosts)
	switch {
	case r.outputsOnly:
		fmt.Fprintln(w, "Only outputs changed since the last apply; the cloud and the hosts match it.")
		return
	case n == 0 && len(r.errors) == 0:
		fmt.Fprintln(w, "No drift: the cloud and the hosts match the last apply.")
		r.writeNotes(w)
		return
	case n == 1:
		fmt.Fprintln(w, "Drift found in 1 resource.")
	case n > 1:
		fmt.Fprintf(w, "Drift found in %d resources.\n", n)
	}
	for _, layer := range []struct {
		name  string
		lines []string
	}{{"Cloud", r.cloud}, {"Hosts", r.hosts}} {
		if len(layer.lines) > 0 {
			fmt.Fprintf(w, "\n%s\n%s\n", layer.name, strings.Join(layer.lines, "\n"))
		}
	}
	for _, e := range r.errors {
		fmt.Fprintf(w, "\n%s\n", e)
	}
	if n > 0 {
		fmt.Fprintln(w, "\nRun conn3x plan to see what Conn3x would change to put them back.")
	}
	r.writeNotes(w)
}

func (r driftReport) writeNotes(w io.Writer) {
	if len(r.notes) > 0 {
		fmt.Fprintf(w, "\nChanged, but your config wouldn't change them back\n%s\n", strings.Join(r.notes, "\n"))
	}
}
