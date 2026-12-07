package convert

import (
	"strings"
	"testing"
)

func TestReportCounts(t *testing.T) {
	var b strings.Builder
	Report(Result{Converted: 1, Unit: "state", Review: []Issue{{Line: 1, Task: "x", Reason: "r"}}, Notes: []Issue{{Line: 2, Task: "y", Reason: "n"}, {Line: 2, Task: "y", Reason: "m"}}}, &b, false)
	for _, want := range []string{"Converted 1 state. 1 thing needs you", "2 notes on converted steps to act on once"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("report %q lacks %q", b.String(), want)
		}
	}
}
