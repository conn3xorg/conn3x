// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// -task-timeout gives up on a host whose command runs too long, and over
// SSH the command on the host ends too, rather than running on after
// conn3x run has reported it failed (#1750).
func TestRunTaskTimeout(t *testing.T) {
	h := startHost(t, "rocky10")
	known := shareKey(t, h)
	w := &workdir{t: t, dir: t.TempDir()}
	inv := "box ansible_host=127.0.0.1 ansible_port=" + h.port + " ansible_user=root\n"
	if err := os.WriteFile(filepath.Join(w.dir, "hosts.ini"), []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	out, code := w.conn3x("run", "-i", "hosts.ini", "-private-key-file", h.keyFile, "-known-hosts-file", known,
		"-task-timeout", "2", "box", "-a", "sleep 8; touch /tmp/ran-on")
	if took := time.Since(start); code != 2 || !strings.Contains(out, "box | failed: timed out after 2 seconds") || took > 6*time.Second {
		t.Fatalf("exit %d after %s:\n%s", code, took, out)
	}
	time.Sleep(9 * time.Second)
	if got := h.exec("", "sh", "-c", "ls /tmp/ran-on 2>/dev/null; pgrep -x sleep || true"); strings.TrimSpace(got) != "" {
		t.Errorf("the command ran on after the timeout: %q", got)
	}
}
