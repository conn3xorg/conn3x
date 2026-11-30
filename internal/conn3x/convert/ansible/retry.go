// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// untilFailed matches an until that holds exactly when the task's own
// result didn't fail: ansible-core's success test is not failed, and
// succeeded, success and successful are all it (plugins/test/core.py).
var untilFailed = regexp.MustCompile(`^(\w+)\s+is\s+(?:succeeded|success|successful|not\s+failed|not\s+failure)$`)

// taskRetry reads a task's until, retries and delay as a step's retry:
// how many tries in all, and the wait between them as a duration. tries is
// 1 when Ansible wouldn't retry, and why says what keeps it for review.
//
// ansible-core (executor/task_executor.py, TaskExecutor._execute) tries
// 1 + retries times, or 1 + 3 with until and no retries, and retries
// whatever the until, so it's the until on the task's own register that
// must hold just when it didn't fail. delay, default 5 (playbook/task.py),
// is slept after a failed try with another to come; below 0 it's 1.
func taskRetry(t map[string]*yaml.Node) (tries int, delay string, why string) {
	until, retries, wait := t["until"], t["retries"], t["delay"]
	if until != nil && until.Kind == yaml.SequenceNode && len(until.Content) == 0 {
		until = nil // ansible-core tests the list's truth, so until: [] is no until
	}
	if until == nil && retries == nil {
		return 1, "", "" // delay alone waits for nothing
	}
	if until != nil {
		if why := untilWhy(until, scalar(t["register"])); why != "" {
			return 0, "", why
		}
	}
	tries = 1 + 3
	if retries != nil {
		n, err := strconv.Atoi(scalar(retries))
		if err != nil {
			return 0, "", fmt.Sprintf("sets retries to %q, which the converter can't read as a whole number", strings.TrimSpace(nodeText(retries)))
		}
		tries = 1 + max(0, n)
	}
	secs := 5.0
	if wait != nil {
		f, err := strconv.ParseFloat(scalar(wait), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, "", fmt.Sprintf("sets delay to %q, which the converter can't read as a number of seconds", strings.TrimSpace(nodeText(wait)))
		}
		secs = f
	}
	if secs < 0 {
		secs = 1
	}
	return tries, (time.Duration(secs * float64(time.Second))).String(), ""
}

// untilWhy says why an until doesn't hold just when the task's own result
// didn't fail, or "" when it does. ansible-core holds until as a list, a
// scalar as a list of one (playbook/base.py), and ends the retries only when
// every item holds (Task._resolve_conditional), so a list converts when each
// item is that same test on the task's own register.
func untilWhy(until *yaml.Node, reg string) string {
	conds := []*yaml.Node{until}
	if until.Kind == yaml.SequenceNode {
		conds = until.Content
	}
	for i, c := range conds {
		if until.Kind == yaml.SequenceNode && c.Kind != yaml.ScalarNode {
			// TemplateEngine.evaluate_conditional raises on anything but a string.
			return fmt.Sprintf("retries until a list whose item %d is itself a list or map, not a condition, and ansible-core fails the task after its first try with \"Conditional expressions must be strings.\"", i+1)
		}
		m := untilFailed.FindStringSubmatch(strings.TrimSpace(scalar(c)))
		if m != nil && m[1] == reg {
			continue
		}
		all := ""
		if len(conds) > 1 {
			all = fmt.Sprintf(", one of %d conditions that must all hold", len(conds))
		}
		return fmt.Sprintf("retries until %q%s, and a step's retry tries again only after a failure; only an until that reads the task's own register as R is succeeded, success, successful, not failed or not failure converts", strings.TrimSpace(nodeText(c)), all)
	}
	return ""
}
