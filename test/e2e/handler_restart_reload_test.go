// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"regexp"
	"strings"
	"testing"
)

type handlerRestartReloadVars struct{ Port, KeyFile, KnownHosts, Rev string }

// One flush restarts and then reloads the same Type=simple unit, whose
// ExecReload is kill -HUP. The restart already reloads everything, so the
// reload doesn't run: run right after systemctl restart returns, its
// SIGHUP would reach the service before it handles the signal and kill it
// (#2424). The service stays up, restarted once per change.
func TestHandlerReloadAfterRestart(t *testing.T) {
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "handler_restart_reload")
	reload := `conn3x_service_action.app__reload["box"]`
	check := func(when, invocation string) string {
		t.Helper()
		if got := strings.TrimSpace(h.exec("", "sh", "-c", "systemctl is-active conn3x-hup || true")); got != "active" {
			t.Fatalf("%s: conn3x-hup is %q, want active", when, got)
		}
		now := strings.TrimSpace(h.exec("", "systemctl", "show", "-p", "InvocationID", "--value", "conn3x-hup"))
		if now == invocation {
			t.Fatalf("%s: the restart didn't run (invocation %q)", when, now)
		}
		if state := w.mustConn3x("state", "show", reload); !reloadRunsFalse.MatchString(state) {
			t.Fatalf("%s: the reload's state doesn't say it didn't run:\n%s", when, state)
		}
		if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
			t.Fatalf("plan %s:\n%s", when, out)
		}
		return now
	}

	vars := handlerRestartReloadVars{h.port, h.keyFile, h.knownHosts, "1"}
	w.writeAs("main.circuit.hcl", vars)
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	first := check("after the first apply", "")

	// The config changes: both handlers fire, and the plan can't say yet
	// whether the reload runs, since that rests on the restart.
	vars.Rev = "2"
	w.writeAs("main.circuit.hcl", vars)
	out := w.mustConn3x("plan", "-no-color")
	if block := planBlock(out, reload); !strings.Contains(block, "runs") || !strings.Contains(block, "(known after apply)") {
		t.Fatalf("changing the config: reload entry:\n%s\nin:\n%s", block, out)
	}
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	check("after changing the config", first)
}

// reloadRunsFalse matches the reload's state line saying it didn't run.
var reloadRunsFalse = regexp.MustCompile(`(?m)^\s*runs\s+= false$`)
