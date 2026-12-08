package convert

import (
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2/hclwrite"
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

// With NotesOnce, a note on several steps is listed once, with each step
// under it.
func TestReportSharedNote(t *testing.T) {
	var b strings.Builder
	Report(Result{Converted: 3, Unit: "state", NotesOnce: true, Notes: []Issue{{File: "a.sls", Line: 1, Task: "x", Reason: "n"}, {File: "a.sls", Line: 1, Task: "x", Reason: "m"}, {File: "a.sls", Line: 5, Task: "y", Reason: "n"}}}, &b, true)
	want := "Converted all 3 states.\n2 notes on converted steps to act on once, also marked TODO(convert):\n  On 2 states: n\n    a.sls line 1, x\n    a.sls line 5, y\n  a.sls line 1, x: m\n"
	if b.String() != want {
		t.Errorf("report\n%s\nwant\n%s", b.String(), want)
	}
	b.Reset()
	notes := []Issue{{Line: 1, Task: "x", Reason: "n"}, {Line: 5, Task: "y", Reason: "n"}}
	Report(Result{Converted: 2, NotesOnce: true, Notes: notes}, &b, false)
	if want := "1 note on converted steps to act on once"; !strings.Contains(b.String(), want) {
		t.Errorf("report %q lacks %q", b.String(), want)
	}
	// Without NotesOnce, as for Ansible, each step's note is listed.
	b.Reset()
	Report(Result{Converted: 2, Notes: notes}, &b, false)
	if want := "Converted all 2 tasks.\n2 notes on converted steps to act on once, also marked TODO(convert):\n  line 1, x: n\n  line 5, y: n\n"; b.String() != want {
		t.Errorf("report\n%s\nwant\n%s", b.String(), want)
	}
}

// A comment quoting a file shows its control characters as escapes, so
// none reaches a terminal that shows the circuit.
func TestCommentEscapes(t *testing.T) {
	f := hclwrite.NewEmptyFile()
	Comment(f.Body(), "minion esc\x1b[31mred\u202e\nnext\tline\r")
	if got, want := string(f.Bytes()), "# minion esc\\u001b[31mred\\u202e\n# next\\u0009line\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
