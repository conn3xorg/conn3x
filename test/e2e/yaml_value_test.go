// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"strings"
	"testing"
)

// yaml_value changes one value in a YAML file and nothing else: comments,
// indentation, quoting and the values it doesn't own stay byte for byte.
func TestYAMLValue(t *testing.T) {
	h := startHost(t, "debian13")
	orig := "# k3s server\nwrite-kubeconfig-mode: \"0644\"\ntls-san:\n  - old.example.com   # the API name\n  - 10.0.0.1\n\n# keep this\nnode-label: ['tier=web']\n"
	h.exec(orig, "sh", "-c", "cat > /etc/app.yaml")
	w := newWorkdir(t, "yamlvalue")
	w.writeAs("main.circuit.hcl", jsonValueVars{Port: h.port, KeyFile: h.keyFile, KnownHosts: h.knownHosts})
	w.mustConn3x("init", "-no-color")
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	want := strings.Replace(orig, "old.example.com", "k3s.example.com", 1) + "log:\n  level: info\n"
	if got := h.exec("", "cat", "/etc/app.yaml"); got != want {
		t.Fatalf("after apply:\n%s\nwant:\n%s", got, want)
	}
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
		t.Fatalf("plan after apply:\n%s", out)
	}

	// Someone changes the name by hand: the plan sees it, and apply puts it back.
	h.exec("", "sed", "-i", "s/k3s.example.com/other.example.com/", "/etc/app.yaml")
	if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "1 to change") {
		t.Fatalf("plan after a change by hand:\n%s", out)
	}
	w.mustConn3x("apply", "-auto-approve", "-no-color")
	if got := h.exec("", "cat", "/etc/app.yaml"); got != want {
		t.Fatalf("after putting it back:\n%s", got)
	}

	// on_remove = "delete" takes log.level out, leaving log: {}; the name stays.
	w.mustConn3x("destroy", "-auto-approve", "-no-color")
	if got := h.exec("", "cat", "/etc/app.yaml"); got != strings.Replace(want, "log:\n  level: info\n", "log:\n  {}\n", 1) {
		t.Fatalf("after destroy:\n%s", got)
	}
}
