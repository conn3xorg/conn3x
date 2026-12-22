// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// A command or shell task's environment becomes the step's; another
// module's, or one that isn't a mapping, stays for review.
func TestConvertCommandEnvironment(t *testing.T) {
	res := convertString(t, "- hosts: all\n  tasks:\n    - command: {cmd: make install, creates: /x}\n      environment: {PREFIX: /opt/app, PATH: /usr/bin}\n")
	hcl := string(res.HCL)
	if res.Converted != 1 || !strings.Contains(hcl, "environment = {") || !strings.Contains(hcl, `PREFIX = "/opt/app"`) {
		t.Errorf("command: converted %d:\n%s", res.Converted, hcl)
	}
	for playbook, reason := range map[string]string{
		// An environment is free text, so a play var in it is withheld
		// (#2220, the structural rule).
		"- hosts: all\n  vars: {prefix: /opt/app}\n  tasks:\n    - command: {cmd: make install, creates: /x}\n      environment: {PREFIX: '{{ prefix }}'}\n": "a value the converter withholds",
		"- hosts: all\n  tasks:\n    - package: {name: htop}\n      environment: {http_proxy: http://p:3128}\n":                                              "uses environment",
		"- hosts: all\n  tasks:\n    - command: {cmd: x, creates: /x}\n      environment: '{{ proxy_env }}'\n":                                               "uses environment",
	} {
		res := convertString(t, playbook)
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("converted %d, review %+v, for:\n%s", res.Converted, res.Review, playbook)
		}
	}
}

// A play's environment reaches each command step, merged under the task's
// own, the task winning a name both set, as Ansible combines them; another
// module in that play stays for review, and a templated play environment
// keeps the play-level TODO (#1753).
func TestConvertPlayEnvironment(t *testing.T) {
	res := convertString(t, "- hosts: all\n  environment: {A: play, B: play}\n  tasks:\n    - command: {cmd: make install, creates: /x}\n      environment: {B: task}\n    - debug: {msg: hi}\n")
	hcl := string(res.HCL)
	if res.Converted != 2 || !strings.Contains(hcl, `A = "play"`) || !strings.Contains(hcl, `B = "task"`) || strings.Contains(hcl, `B = "play"`) || strings.Contains(hcl, "TODO(convert):") {
		t.Errorf("merge: converted %d, review %+v:\n%s", res.Converted, res.Review, hcl)
	}
	res = convertString(t, "- hosts: all\n  environment: {http_proxy: http://p:3128}\n  tasks:\n    - shell: {cmd: curl -sO http://x, creates: /x}\n    - package: {name: htop}\n")
	if res.Converted != 1 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "a package step has nowhere to pass those variables on") || !strings.Contains(string(res.HCL), `http_proxy = "http://p:3128"`) {
		t.Errorf("package in an environment play: converted %d, review %+v:\n%s", res.Converted, res.Review, res.HCL)
	}
	res = convertString(t, "- hosts: all\n  environment: '{{ proxy_env }}'\n  tasks:\n    - command: {cmd: x, creates: /x}\n")
	if !strings.Contains(string(res.HCL), "sets environment, which the converter doesn't carry over") {
		t.Errorf("templated play environment:\n%s", res.HCL)
	}
	res = convertString(t, "- hosts: all\n  environment: {http_proxy: '{{ proxy }}'}\n  tasks:\n    - command: {cmd: x, creates: /x}\n")
	if !strings.Contains(string(res.HCL), "sets environment, which the converter doesn't carry over") {
		t.Errorf("play environment with Jinja:\n%s", res.HCL)
	}
}
