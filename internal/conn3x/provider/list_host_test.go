// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"strings"
	"testing"
)

// A timer whose drop-ins change it isn't adopted from its units alone: the
// step would hold what the units say, not what systemd runs.
func TestTimerJSONRefusesDropIns(t *testing.T) {
	const service = "[Service]\nType=oneshot\nExecStart=/usr/local/bin/backup.sh\n"
	const timer = "[Timer]\nOnCalendar=daily\n"
	if got := timerJSON("backup", service, timer, nil); !strings.Contains(got, `"on_calendar":"daily"`) {
		t.Fatalf("without drop-ins: %s", got)
	}
	got := timerJSON("backup", service, timer, []string{"/etc/systemd/system/backup.timer.d"})
	if !strings.Contains(got, `"skip"`) || !strings.Contains(got, "/etc/systemd/system/backup.timer.d") {
		t.Fatalf("with a drop-in: %s", got)
	}
}

// A cron.d job keeps a 0600 mode when generate adopts it, and one a cron
// step can't write is skipped, not widened to 0644.
func TestCronJSONMode(t *testing.T) {
	const job = "5 2 * * * root /usr/local/bin/backup\n"
	for mode, want := range map[string]string{
		"644": `{"attrs":{"command":"/usr/local/bin/backup","name":"backup","schedule":"5 2 * * *"}}`,
		"600": `{"attrs":{"command":"/usr/local/bin/backup","mode":"0600","name":"backup","schedule":"5 2 * * *"}}`,
		"640": `{"skip":"has mode 640, and a cron step writes only 0644 or 0600"}`,
	} {
		if got := cronJSON("backup", mode, job); got != want {
			t.Errorf("mode %s: %s\nwant %s", mode, got, want)
		}
	}
}
