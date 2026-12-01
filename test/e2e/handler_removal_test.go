// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

type handlerRemovalVars struct {
	Port, KeyFile, KnownHosts, OnRemove string
	Vhosts                              []string
}

// An item leaving a looping step's for_each fires the step's handler only
// when its removal changed the host: on_remove = "delete" removes the file,
// so the service reloads; "forget" leaves it, so nothing reloads (#1570).
func TestHandlerOnItemRemoval(t *testing.T) {
	for onRemove, fires := range map[string]bool{"forget": false, "delete": true} {
		t.Run(onRemove, func(t *testing.T) {
			h := startHost(t, "rocky10")
			w := newWorkdir(t, "handler_removal")
			reloads := func() int {
				return strings.Count(h.exec("", "sh", "-c", "cat /var/log/conn3x-demo-reloads 2>/dev/null || true"), "reload")
			}
			vars := handlerRemovalVars{h.port, h.keyFile, h.knownHosts, onRemove, []string{"a", "b", "c"}}
			w.writeAs("main.circuit.hcl", vars)
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("second plan:\n%s", out)
			}
			before := reloads()

			vars.Vhosts = []string{"a", "c"}
			w.writeAs("main.circuit.hcl", vars)
			out := w.mustConn3x("plan", "-no-color")
			if !strings.Contains(out, `conn3x_file.app__vhosts["box/b"] will be destroyed`) {
				t.Fatalf("dropping b:\n%s", out)
			}
			// The handler records its new triggers in place either way; the
			// reloads below say whether it ran.
			if !strings.Contains(out, `conn3x_service_action.app__reload["box"] will be updated in-place`) {
				t.Fatalf("dropping b doesn't update the handler:\n%s", out)
			}
			w.mustConn3x("apply", "-auto-approve", "-no-color")
			want := before
			if fires {
				want++
			}
			if got := reloads(); got != want {
				t.Fatalf("reloads = %d, want %d", got, want)
			}
			kept := strings.TrimSpace(h.exec("", "sh", "-c", "test -f /etc/conn3x-vhosts/b.conf && echo kept || echo gone"))
			if (kept == "kept") == fires {
				t.Fatalf("b.conf %s with on_remove = %q", kept, onRemove)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after dropping b:\n%s", out)
			}
		})
	}
}
