// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"errors"
	"fmt"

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
var (
	maxSource              int64 = 10 << 20
	maxTasks, maxTaskBytes       = 250000, 64 << 20
)

// spend is what the tasks of a run hold so far, and whether that's more
// than the budget.
type spend struct {
	n, b int
	full bool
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

// spentWhy is why a run over the budget goes to review.
func spentWhy() string {
	return fmt.Sprintf("brings what the tasks of the run hold to more than %d tasks and loop items, or %d bytes once their variables are filled in, the most the converter converts, so no task of the run converts", maxTasks, maxTaskBytes)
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

// scan reads p for a search of the role's files once a conversion, not
// once for each name searched for.
func (c *converter) scan(p string) ([]byte, error) {
	if r, ok := c.scans[p]; ok {
		return r.b, r.err
	}
	var r read
	r.b, r.err = c.readFile(p)
	if c.scans == nil {
		c.scans = map[string]read{}
	}
	c.scans[p] = r
	return r.b, r.err
}

// charge adds b bytes filled into the task to the run's budget, before
// they're copied, failing the task once the run is over it.
func (in *input) charge(b int) bool {
	if in.spent.charge(0, b) {
		return true
	}
	in.fail(spentWhy())
	return false
}
