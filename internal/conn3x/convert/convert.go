// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package convert holds what every converter from another tool shares: the
// result it returns, the review report printed from it, and the helpers that
// name blocks and write comments into the circuits.
package convert

import (
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
)

// Issue is a task the converter left for a person to review.
type Issue struct {
	Task   string
	File   string // the file the line is in, relative to the playbook or role
	Line   int
	Reason string
}

// Result is a converted playbook.
type Result struct {
	HCL       []byte // the circuits, as a .tf file meant to sit beside the playbook
	Converted int    // tasks translated in full
	Review    []Issue
	// Notes are TODO(convert) lines on steps that did convert: one-off work
	// such as deleting what Ansible left behind. They don't count as left to
	// do, since the converter writes them on every run.
	Notes []Issue
	// Files is a converted role: each file of the circuit directory, by its
	// path in it. HCL is empty then. For a playbook converted with
	// Options.Roles, it holds the circuit directory of each role the
	// playbook runs, by its path beside the playbook's own file. For Salt
	// states, the files the circuit reads from files/, by their path beside
	// it.
	Files map[string][]byte
	// Variables are what a converted role's circuit takes besides its hosts
	// and login.
	Variables []string
	// Unit is what the summary counts, such as state; task when empty.
	Unit string
	// NotesOnce lists a note on several steps once, with the steps under
	// it, as the circuit writes it once.
	NotesOnce bool
}

// Report says what converted and lists what's left, returning the exit code.
// Notes on converted steps are listed too, but leave the exit code alone.
func Report(res Result, stderr io.Writer, files bool) int {
	code := 0
	unit := res.Unit
	if unit == "" {
		unit = "task"
	}
	if len(res.Review) == 0 {
		if res.Converted == 1 {
			fmt.Fprintf(stderr, "Converted the 1 %s.\n", unit)
		} else {
			fmt.Fprintf(stderr, "Converted all %d %ss.\n", res.Converted, unit)
		}
	} else {
		things := "things need"
		if len(res.Review) == 1 {
			things = "thing needs"
		}
		units := unit + "s"
		if res.Converted == 1 {
			units = unit
		}
		fmt.Fprintf(stderr, "Converted %d %s. %d %s you; each is marked TODO(convert):\n", res.Converted, units, len(res.Review), things)
		listIssues(stderr, res.Review, files, unit)
		code = 3
	}
	if len(res.Notes) > 0 {
		var order []any
		on := map[any][]Issue{}
		for i, n := range res.Notes {
			var key any = i
			if res.NotesOnce {
				key = n.Reason
			}
			if on[key] == nil {
				order = append(order, key)
			}
			on[key] = append(on[key], n)
		}
		notes := "notes on converted steps"
		if len(order) == 1 {
			notes = "note on a converted step"
			if len(res.Notes) > 1 {
				notes = "note on converted steps"
			}
		}
		fmt.Fprintf(stderr, "%d %s to act on once, also marked TODO(convert):\n", len(order), notes)
		for _, r := range order {
			if steps := on[r]; len(steps) == 1 {
				listIssues(stderr, steps, files, unit)
			} else {
				fmt.Fprintf(stderr, "  On %d %ss: %s\n", len(steps), unit, printable(steps[0].Reason))
				for _, n := range steps {
					fmt.Fprintf(stderr, "    %s\n", where(n, files, unit))
				}
			}
		}
	}
	return code
}

// printable shows control and formatting characters as escapes. Task names,
// reasons and file names quote the playbook, which could otherwise move the
// cursor or repaint the summary.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			fmt.Fprintf(&b, `\u%04x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func listIssues(stderr io.Writer, issues []Issue, files bool, unit string) {
	for _, r := range issues {
		fmt.Fprintf(stderr, "  %s: %s\n", where(r, files, unit), printable(r.Reason))
	}
}

// where names the step an issue is on, and where it is.
func where(r Issue, files bool, unit string) string {
	name := printable(r.Task)
	if name == "" {
		name = "(unnamed " + unit + ")"
	}
	switch {
	case files && r.Line > 0:
		return fmt.Sprintf("%s line %d, %s", printable(r.File), r.Line, name)
	case files:
		return fmt.Sprintf("%s, %s", printable(r.File), name)
	default:
		return fmt.Sprintf("line %d, %s", r.Line, name)
	}
}

// Comment writes text as comment lines. Text often quotes the playbook, so
// each of its lines gets its own #, or the rest would be read as HCL, and
// control characters are escaped, so none can repaint a terminal that
// shows the file.
func Comment(body *hclwrite.Body, text string) {
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r", " "), "\n") {
		body.AppendUnstructuredTokens(hclwrite.Tokens{
			{Type: hclsyntax.TokenComment, Bytes: []byte("# " + printable(strings.TrimRight(line, " ")) + "\n")},
		})
	}
}

var nonIdent = regexp.MustCompile(`[^a-z0-9]+`)

// Slug makes a valid identifier with no double underscore.
func Slug(s string) string {
	s = strings.Trim(nonIdent.ReplaceAllString(strings.ToLower(s), "_"), "_")
	if s == "" {
		s = "unnamed"
	}
	if s[0] >= '0' && s[0] <= '9' {
		s = "n_" + s
	}
	return s
}

// Unique returns name, or name with the first free _N suffix when used
// already holds it, and records the name it returns in used.
func Unique(name string, used map[string]int) string {
	used[name]++
	for n := used[name]; n > 1; n++ {
		// Skip a suffixed name already taken, as by a play called web_2.
		if next := fmt.Sprintf("%s_%d", name, n); used[next] == 0 {
			used[name], used[next] = n, 1
			return next
		}
	}
	return name
}
