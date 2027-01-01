// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"

	"github.com/hashicorp/hcl/v2/hclwrite"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// maxSource is the largest template, copy src, script or signing key the
// converter reads. maxTasks and maxTaskBytes bound what the tasks of a
// run hold: how many tasks and loop items are converted, and the bytes of
// each source read, each template again for each task that renders it,
// and each variable's value filled into a task or template. A role a
// playbook runs spends from the playbook's budget. Variables for the
// tests.
//
// maxTaskWork bounds the bytes filled into the copies of a task the
// converter makes to check each of its loop's items, which it doesn't
// keep: about a second of copying. maxRunWork bounds the same across the
// run, about eight seconds.
var (
	maxSource              int64 = 10 << 20
	maxTasks, maxTaskBytes       = 250000, 64 << 20
	maxTaskWork                  = 1 << 30
	maxRunWork             int64 = 8 << 30
	// maxDefaultBytes bounds the values of a role's defaults built from
	// others, all told (#2386).
	maxDefaultBytes = 64 << 20
	// smallFactBytes is the most a fact's text may grow a value by without
	// counting toward maxDefaultBytes across the role's readers (#2397).
	smallFactBytes = 1 << 20
)

// spend is what the tasks of a run hold so far, and whether that's more
// than the budget.
type spend struct {
	n, b int
	w    int64 // what loop items' checks fill in
	full bool
	// git is whether the run read a file under a .git directory, which
	// the no_log gate skips, so it can't vouch for the run (#2220).
	git bool
}

// charge adds n tasks and b bytes to the run, before they're made, and is
// whether the run is still in the budget.
func (s *spend) charge(n, b int) bool {
	if s == nil {
		return true
	}
	s.n, s.b = s.n+n, s.b+b
	s.full = s.full || s.n > maxTasks || s.b > maxTaskBytes
	return !s.full
}

// work adds b bytes filled into a loop item's check, which isn't kept, to
// the run, and is whether the run is still in the budget.
func (s *spend) work(b int) bool {
	if s == nil {
		return true
	}
	s.w += int64(b)
	s.full = s.full || s.w > maxRunWork
	return !s.full
}

// spentWhy is why a run over the budget goes to review.
func spentWhy() string {
	return fmt.Sprintf("brings what the tasks of the run hold to more than %d tasks and loop items, or %d bytes once their variables are filled in, or what the checks of their loop items fill in to more than %d bytes, the most the converter converts, so no task of the run converts", maxTasks, maxTaskBytes, maxRunWork)
}

var errSpent = errors.New("the run already holds more than the converter converts, so the converter didn't read it")

// spentResult is the whole result of a run over the budget, from the
// playbook or role from, whose file the issue names: what was converted
// is dropped, as what the converter could still have made depends on
// where it stopped.
func spentResult(from, file string) Result {
	f := hclwrite.NewEmptyFile()
	body := f.Body()
	convert.Comment(body, fmt.Sprintf("Converted from %s by conn3x convert ansible.", from))
	convert.Comment(body, "Search for TODO(convert) to find what still needs a person.")
	body.AppendNewline()
	why := spentWhy()
	convert.Comment(body, fmt.Sprintf("TODO(convert): %s %s.", file, why))
	var res Result
	res.HCL = hclwrite.Format(f.Bytes())
	res.Review = []Issue{{Task: "run", File: file, Line: 1, Reason: why}}
	return res
}

// tooBig is the error for a file larger than the most, in bytes, the
// converter reads.
type tooBig int64

func (t tooBig) Error() string {
	return fmt.Sprintf("it's larger than %d MiB, the most the converter reads", int64(t)>>20)
}

// read is a file's bytes, or why not, kept once a conversion.
type read struct {
	b   []byte
	err error
}

// source reads a template, copy src, script or signing key at p once a
// conversion, by that exact name, refusing one larger than maxSource
// unread. Each name is charged to the run once, as links can give one file
// many names; none is read once the run is over its budget.
func (c *converter) source(p string) ([]byte, error) {
	if r, ok := c.srcs[p]; ok {
		return r.b, r.err
	}
	if c.spent != nil && c.spent.full {
		return nil, errSpent
	}
	var r read
	r.b, r.err = c.readMax(p, maxSource)
	c.spent.charge(0, len(r.b))
	if c.srcs == nil {
		c.srcs = map[string]read{}
	}
	c.srcs[p] = r
	return r.b, r.err
}

// mentions reports whether the file at p names x as re finds it, reading
// it once a conversion, not once for each name searched for. A file
// larger than maxSource isn't read, and counts as naming it: a caller
// for whom a mention doesn't only leave more for review checks unscanned.
func (c *converter) mentions(p, x string, re *regexp.Regexp) bool {
	src, err := c.scan(p)
	// A whole-word match needs x in the text: Contains first is much
	// faster than the regexp.
	return c.unscanned(p) || err == nil && bytes.Contains(src, []byte(x)) && re.Match(src)
}

// unscanned reports whether the file at p is too large for scan to read.
func (c *converter) unscanned(p string) bool {
	_, err := c.scan(p)
	var big tooBig
	return errors.As(err, &big)
}

func (c *converter) scan(p string) ([]byte, error) {
	if r, ok := c.scans[p]; ok {
		return r.b, r.err
	}
	var r read
	r.b, r.err = c.readMax(p, maxSource)
	if c.scans == nil {
		c.scans = map[string]read{}
	}
	c.scans[p] = r
	return r.b, r.err
}

// workWhy is why a loop item's check that brings its task's past
// maxTaskWork goes to review, with its task.
func workWhy() string {
	return fmt.Sprintf("its check, with those of the items before it, fills in more than %d bytes of variables, the most the converter checks for one task; write the task once per item, or with shorter values", maxTaskWork)
}

// spend adds b bytes filled into the task, before they're copied: to the
// run's budget, or for the check of a loop item, which isn't kept, to
// its task's work. It's why the task can't take them, or "".
func (in *input) spend(b int) string {
	if in.work != nil {
		if !in.spent.work(b) {
			return spentWhy()
		}
		if *in.work += b; *in.work > maxTaskWork {
			return workWhy()
		}
		return ""
	}
	if in.spent.charge(0, b) {
		return ""
	}
	return spentWhy()
}

// charge is spend, failing the task when it can't take b bytes.
func (in *input) charge(b int) bool {
	if why := in.spend(b); why != "" {
		in.fail(why)
		return false
	}
	return true
}
