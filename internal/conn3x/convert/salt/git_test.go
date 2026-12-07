// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"testing"
)

// The converted steps of git.written check out what Salt checked out,
// which salt.gen.py read into git.salt.json, before and after the dev
// branch moved on: a git step resolves its ref on the remote each run, as
// ls-remote lists it, so the remote's refs say what it checks out. Salt
// kept HEAD on a local branch each time, as the note says.
func TestGitMatchesSalt(t *testing.T) {
	type checkout struct {
		Branch, Commit string
		Commits        int
		Shallow        bool
	}
	var want struct {
		Remote, Moved map[string]string
		First, Second map[string]checkout
	}
	res, steps := convertedSteps(t, "git.written", "git.salt.json", &want)
	resolve := func(refs map[string]string, ref string) string {
		for _, r := range []string{ref, "refs/tags/" + ref + "^{}", "refs/heads/" + ref, "refs/tags/" + ref} {
			if c, ok := refs[r]; ok {
				return c
			}
		}
		return ""
	}
	if noteWith(res, "Salt keeps HEAD on a local branch") == "" {
		t.Error("no note on the local branch")
	}
	for _, s := range steps {
		dest, ref := s.str("dest", ""), s.str("ref", "HEAD")
		for _, run := range []struct {
			refs map[string]string
			got  checkout
		}{{want.Remote, want.First[dest]}, {want.Moved, want.Second[dest]}} {
			if c := resolve(run.refs, ref); c == "" || c != run.got.Commit || run.got.Branch == "" {
				t.Errorf("%s: ref %s is %s, Salt checked out %+v", dest, ref, c, run.got)
			}
		}
		if d, ok := s.args["depth"]; ok != want.First[dest].Shallow || ok && (d.AsBigFloat().String() != "1" || want.First[dest].Commits != 1) {
			t.Errorf("%s: depth %v, Salt fetched %+v", dest, d, want.First[dest])
		}
	}
	if len(steps) != len(want.First) || want.Remote["refs/heads/dev"] == want.Moved["refs/heads/dev"] {
		t.Errorf("%d steps for %d checkouts, or dev didn't move", len(steps), len(want.First))
	}
}
