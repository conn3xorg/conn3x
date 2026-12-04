// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// kvProgram is the script module from the script step's docs: it keeps one
// KEY=VALUE line in a file.
const kvProgram = `#!/usr/bin/env python3
import json, os, sys
req = json.load(sys.stdin)
a = req["args"]
path, key, value = a["path"], a["key"], a["value"]
def current():
    try:
        with open(path) as f:
            for line in f:
                k, _, v = line.rstrip("\n").partition("=")
                if k == key:
                    return v
    except FileNotFoundError:
        pass
    return None
mode = req["mode"]
if mode == "read":
    out = {"state": {"value": current()}}
elif mode == "plan":
    have = (req["state"] or {}).get("value")
    out = {"in_sync": have == value, "changes": [] if have == value else [{"path": key, "before": have, "after": value}]}
elif mode == "apply":
    lines = []
    if os.path.exists(path):
        with open(path) as f:
            lines = [l for l in f.read().splitlines() if l.partition("=")[0] != key]
    lines.append(f"{key}={value}")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    out = {"state": {"value": value}, "changed": True}
else:
    out = {}
print(json.dumps(out))
`

// A script step's plan says what its apply would change, as the program's
// own plan puts it: for a new step, by asking the host, and for drift, from
// what the refresh found. A step in line says nothing (#1770's spike).
func TestScriptStepPlanShowsChanges(t *testing.T) {
	h := startHost(t, "rocky10")
	h.exec("", "sh", "-c", "printf 'MODE=dev\\n' > /etc/app.env")
	w := newWorkdir(t, "scriptstep")
	w.write(circuitVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts})
	if err := os.WriteFile(filepath.Join(w.dir, "kv.py"), []byte(kvProgram), 0o644); err != nil {
		t.Fatal(err)
	}
	w.mustConn3x("init", "-no-color")
	out := w.mustConn3x("plan", "-no-color")
	if !strings.Contains(out, "the apply changes, as the program's plan says") || !strings.Contains(out, `"before": "dev"`) || !strings.Contains(out, `"after": "prod"`) {
		t.Fatalf("first plan doesn't say what changes:\n%s", out)
	}
	if got := h.exec("", "cat", "/etc/app.env"); got != "MODE=dev\n" {
		t.Fatalf("the plan changed the host: %q", got)
	}
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") || strings.Contains(out, "the apply changes") {
		t.Fatalf("plan after apply:\n%s", out)
	}
	h.exec("", "sh", "-c", "printf 'MODE=test\\n' > /etc/app.env")
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, `"before": "test"`) {
		t.Fatalf("plan after drift doesn't say what changes:\n%s", out)
	}
}
