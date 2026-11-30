// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// until on the task's own result not failing, with retries and delay,
// becomes the step's retry; any other until stays for review.
func TestUntilRetries(t *testing.T) {
	for name, tc := range map[string]struct {
		keys    string // the task's keys after its module
		want    string // in the HCL, when it converts
		reason  string // in the review reason, when it doesn't
		noRetry bool
	}{
		"succeeded": {keys: "register: result\n  until: result is succeeded\n  retries: 5\n  delay: 10",
			want: "retry {\n      attempts = 6\n      delay    = \"10s\"\n    }"},
		"success":    {keys: "register: r\n  until: r is success\n  retries: 3\n  delay: 2", want: "attempts = 4\n      delay    = \"2s\""},
		"successful": {keys: "register: r\n  until: r is successful\n  retries: 1\n  delay: 0", want: "attempts = 2\n      delay    = \"0s\""},
		"not failed": {keys: "register: r\n  until: r is not failed\n  retries: 12\n  delay: 5", want: "attempts = 13"},
		"not failure": {keys: "register: r\n  until: r is   not failure\n  retries: 2\n  delay: 1.5",
			want: "attempts = 3\n      delay    = \"1.5s\""},
		"until alone, Ansible's 3 retries and 5s": {keys: "register: r\n  until: r is succeeded", want: "attempts = 4\n      delay    = \"5s\""},
		"retries without until retries a failure": {keys: "retries: 2\n  delay: 1", want: "attempts = 3"},
		"negative delay is 1s":                    {keys: "retries: 2\n  delay: -3", want: "delay    = \"1s\""},
		"retries 0 is one try":                    {keys: "register: r\n  until: r is succeeded\n  retries: 0", noRetry: true},
		"delay alone does nothing":                {keys: "delay: 10", noRetry: true},
		"another register":                        {keys: "register: r\n  until: other is succeeded\n  retries: 2", reason: `retries until "other is succeeded"`},
		"reads the result":                        {keys: "register: r\n  until: \"'OK' in r.msg\"\n  retries: 2", reason: "tries again only after a failure"},
		"is failed":                               {keys: "register: r\n  until: r is failed\n  retries: 2", reason: "tries again only after a failure"},
		"retries from a variable":                 {keys: "register: r\n  until: r is succeeded\n  retries: \"{{ n }}\"", reason: `sets retries to "{{ n }}"`},
		"delay from a variable":                   {keys: "register: r\n  until: r is succeeded\n  retries: 2\n  delay: \"{{ d }}\"", reason: `sets delay to "{{ d }}"`},
		// ansible-core holds until as a list, a scalar as a list of one, and
		// stops retrying when every item holds.
		"a list of one":                   {keys: "register: r\n  until: [r is succeeded]\n  retries: 5\n  delay: 10", want: "attempts = 6\n      delay    = \"10s\""},
		"a block list of one, no retries": {keys: "register: r\n  until:\n    - r is not failed", want: "attempts = 4\n      delay    = \"5s\""},
		"a list of the same test":         {keys: "register: r\n  until: [r is succeeded, r is not failed]\n  retries: 2", want: "attempts = 3"},
		"an empty list with retries":      {keys: "register: r\n  until: []\n  retries: 4\n  delay: 0", want: "attempts = 5\n      delay    = \"0s\""},
		"an empty list alone is one try":  {keys: "register: r\n  until: []", noRetry: true},
		"a list with another condition":   {keys: "register: r\n  until: [r is succeeded, \"'go' in r.stdout\"]\n  retries: 5", reason: `retries until "'go' in r.stdout", one of 2 conditions that must all hold`},
		"a list with another register":    {keys: "register: r\n  until: [r is succeeded, other is succeeded]\n  retries: 5", reason: `retries until "other is succeeded", one of 2`},
		"a list holding a list":           {keys: "register: r\n  until: [[r is succeeded]]\n  retries: 5", reason: "item 1 is itself a list or map, not a condition, and ansible-core fails the task after its first try"},
		"a list holding a list second":    {keys: "register: r\n  until: [r is succeeded, [r is succeeded]]\n  retries: 5", reason: "item 2 is itself a list or map"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, map[string]string{"tasks/main.yml": "- name: Key\n  command: curl -fsSLo /etc/key https://example.com/key\n  args:\n    creates: /etc/key\n  " + tc.keys + "\n"})
			res, err := ConvertRole(dir)
			if err != nil {
				t.Fatal(err)
			}
			var hcl strings.Builder
			for _, b := range res.Files {
				hcl.Write(b)
			}
			out := hcl.String()
			if tc.reason != "" {
				if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, tc.reason) {
					t.Fatalf("converted %d, review %+v; want it for review with %q\n%s", res.Converted, res.Review, tc.reason, out)
				}
				return
			}
			if res.Converted != 1 || len(res.Review) != 0 {
				t.Fatalf("converted %d, review %+v\n%s", res.Converted, res.Review, out)
			}
			if tc.noRetry == strings.Contains(out, "retry {") || !strings.Contains(out, tc.want) {
				t.Fatalf("want retry %v with %q:\n%s", !tc.noRetry, tc.want, out)
			}
			if strings.Contains(out, "register") {
				t.Fatalf("the register only until read is still there:\n%s", out)
			}
		})
	}
}

// A register something else reads isn't dropped with the until.
func TestUntilRegisterReadElsewhere(t *testing.T) {
	dir := writeRole(t, map[string]string{"tasks/main.yml": `- name: Key
  command: curl -fsSLo /etc/key https://example.com/key
  args:
    creates: /etc/key
  register: result
  until: result is succeeded
  retries: 2
- name: Show
  debug:
    msg: "{{ result.stdout }}"
`})
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Review {
		if strings.Contains(r.Reason, "retr") {
			t.Fatalf("the retry itself stays for review: %+v", res.Review)
		}
	}
	if len(res.Review) == 0 || !strings.Contains(res.Review[0].Reason, "result") {
		t.Fatalf("the register another task reads went without a word: converted %d, review %+v", res.Converted, res.Review)
	}
}

// Two tasks that register the same name, each read only by its own until,
// as geerlingguy.repo-epel's are, both convert, and neither keeps it.
func TestUntilSharedRegisterName(t *testing.T) {
	dir := writeRole(t, map[string]string{"tasks/main.yml": `- name: Key
  command: curl -fsSLo /etc/key https://example.com/key
  args:
    creates: /etc/key
  register: result
  until: result is succeeded
  retries: 5
  delay: 10
- name: Repo
  command: curl -fsSLo /etc/repo https://example.com/repo
  args:
    creates: /etc/repo
  register: result
  until: result is succeeded
  retries: 5
  delay: 10
`})
	res, err := ConvertRole(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Files["main.circuit.hcl"])
	if res.Converted != 2 || len(res.Review) != 0 || strings.Count(out, "attempts = 6") != 2 || strings.Contains(out, "register") {
		t.Fatalf("converted %d, review %+v\n%s", res.Converted, res.Review, out)
	}
}
