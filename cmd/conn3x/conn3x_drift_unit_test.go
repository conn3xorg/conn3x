// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	runreport "github.com/opentofu/opentofu/internal/conn3x/report"
)

// runPlan reads the plan's stream and keeps its exit code, and says when
// the plan couldn't start or its stream couldn't be read in full.
func TestRunPlanReadsTheStream(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the plan here is a sh script")
	}
	drifted := `{"type":"resource_drift","change":{"resource":{"addr":"conn3x_file.a","resource_type":"conn3x_file"},"action":"update"}}`
	var errOut strings.Builder
	r, code, err := runPlan(exec.Command("sh", "-c", "echo '"+drifted+"'; echo planning >&2; exit 2"), &errOut)
	if err != nil || code != 2 || len(r.hosts) != 1 || errOut.String() != "planning\n" {
		t.Fatalf("exit %d, %+v, %v, stderr %q", code, r, err, errOut.String())
	}

	if _, code, err := runPlan(exec.Command(filepath.Join(t.TempDir(), "no-conn3x")), &errOut); code != 1 || err == nil || !strings.Contains(err.Error(), "running the plan") {
		t.Errorf("a plan that can't start: exit %d, %v", code, err)
	}

	saved := runreport.MaxLine
	runreport.MaxLine = 16
	defer func() { runreport.MaxLine = saved }()
	if _, code, err := runPlan(exec.Command("sh", "-c", "echo '"+drifted+"'"), &errOut); code != 1 || err == nil || !strings.Contains(err.Error(), "drift can't say what changed") {
		t.Errorf("a long line: exit %d, %v", code, err)
	}
}

// Only errors, and hosts the refresh couldn't reach, are drift's errors,
// once each; a line that isn't JSON, or a mere warning, is passed over.
func TestReadDriftKeepsOnlyErrors(t *testing.T) {
	stream := strings.Join([]string{
		"not json",
		`{"type":"diagnostic","diagnostic":{"severity":"warning","summary":"Deprecated argument"}}`,
		`{"type":"diagnostic","diagnostic":{"severity":"error","summary":"Boom"}}`,
		`{"type":"diagnostic","diagnostic":{"severity":"error","summary":"Boom"}}`,
		`{"type":"diagnostic","diagnostic":{"severity":"error","summary":"Bad","detail":"line one\nline two"}}`,
		`{"type":"resource_drift","change":{"resource":{"addr":"aws_s3_bucket.b","resource_type":"aws_s3_bucket"},"action":"delete"}}`,
		`{"type":"planned_change","change":{"resource":{"addr":"aws_s3_bucket.c"},"action":"create"}}`,
	}, "\n")
	r, err := readDrift(strings.NewReader(stream))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"Error: Boom", "Error: Bad\n  line one\n  line two"}; strings.Join(r.errors, "|") != strings.Join(want, "|") {
		t.Errorf("errors %q", r.errors)
	}
	// A cloud resource that's gone is drift, but nothing a plan changes back.
	if len(r.cloud) != 1 || !strings.Contains(r.cloud[0], "gone") || len(r.changedCloud) != 0 || len(r.planned) != 0 {
		t.Errorf("report %+v", r)
	}
}

// A refresh that only sets a handler's runs back to false isn't drift, so
// the plan's exit 2 for it becomes 0 (#1596); anything else still counts.
func TestRunPlanIgnoresAHandlerRunsReset(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the plan here is a sh script")
	}
	handler := `{"type":"resource_drift","change":{"resource":{"addr":"conn3x_service_action.web__reload[\"web1\"]","resource_type":"conn3x_service_action"},"action":"update"}}`
	command := `{"type":"resource_drift","change":{"resource":{"addr":"conn3x_command_action.nfs__reexport[\"files\"]","resource_type":"conn3x_command_action"},"action":"update"}}`
	file := `{"type":"resource_drift","change":{"resource":{"addr":"conn3x_file.a","resource_type":"conn3x_file"},"action":"update"}}`
	output := `{"type":"outputs","outputs":{"ip":{"sensitive":false,"action":"update"}}}`
	same := `{"type":"outputs","outputs":{"ip":{"sensitive":false,"action":"noop"}}}`
	for _, c := range []struct {
		name  string
		lines []string
		code  int
		hosts int
	}{
		{"handlers only", []string{handler, command, same}, 0, 0},
		{"and a file", []string{handler, file}, 2, 1},
		{"and an output", []string{handler, output}, 2, 0},
		{"an output alone", []string{output}, 2, 0},
	} {
		var echo []string
		for _, l := range c.lines {
			echo = append(echo, "echo '"+l+"'")
		}
		r, code, err := runPlan(exec.Command("sh", "-c", strings.Join(echo, "; ")+"; exit 2"), &strings.Builder{})
		if err != nil || code != c.code || len(r.hosts) != c.hosts {
			t.Errorf("%s: exit %d, %+v, %v", c.name, code, r, err)
		}
	}
}
