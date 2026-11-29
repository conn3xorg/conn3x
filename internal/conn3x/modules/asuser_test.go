// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package modules

import (
	"strings"
	"testing"
)

// The su fallback ends options before the user, so a user that starts
// with - can't become an option to su, which would then stay root.
func TestAsUserSuEndsOptions(t *testing.T) {
	line := AsUser("app", "id -un")
	if !strings.Contains(line, "su -- 'app' -c ") {
		t.Fatalf("su fallback doesn't pass -- before the user:\n%s", line)
	}
	if strings.Contains(line, "su 'app'") {
		t.Fatalf("su fallback still takes the user without --:\n%s", line)
	}
}
