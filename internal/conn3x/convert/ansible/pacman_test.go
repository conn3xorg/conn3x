// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// community.general.pacman becomes package steps, but a refresh or a full
// upgrade stays for review: on Arch, refreshing for one package is a
// partial upgrade.
func TestConvertPacman(t *testing.T) {
	for task, want := range map[string][]string{
		"community.general.pacman: {name: nginx, state: present}":                     {"package {", `name = "nginx"`},
		"community.general.pacman: {name: [tree, curl], state: installed}":            {`name = "tree"`, `name = "curl"`},
		"community.general.pacman: {name: nginx, state: latest, update_cache: false}": {`state = "latest"`},
		"pacman: {name: tree, state: removed, upgrade: no}":                           {`state = "absent"`},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - name: arch pkg\n      "+task+"\n")
		if res.Converted != 1 || len(res.Review) != 0 {
			t.Errorf("%s: converted %d, review %+v\n%s", task, res.Converted, res.Review, res.HCL)
			continue
		}
		if strings.Contains(string(res.HCL), "update_cache dropped") {
			t.Errorf("%s: a pacman step says Conn3x refreshes the package lists:\n%s", task, res.HCL)
		}
		for _, w := range want {
			if !strings.Contains(string(res.HCL), w) {
				t.Errorf("%s: missing %q:\n%s", task, w, res.HCL)
			}
		}
	}
	for task, reason := range map[string]string{
		"community.general.pacman: {name: nginx, update_cache: true}":          "partial upgrade",
		"community.general.pacman: {upgrade: true}":                            "partial upgrade",
		"community.general.pacman: {name: nginx, update_cache: '{{ fresh }}'}": "partial upgrade",
		"community.general.pacman: {name: extra/nginx}":                        "cannot be a package step",
		"community.general.pacman: {name: nginx, extra_args: --asdeps}":        "extra_args",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - "+task+"\n")
		if res.Converted != 0 || !strings.Contains(reasons(res), reason) {
			t.Errorf("%s: converted %d, review %q, want %q", task, res.Converted, reasons(res), reason)
		}
	}
}

// A generic package task may run on Arch, where Conn3x never refreshes for
// one package, so its note says so.
func TestConvertPackageUpdateCacheNote(t *testing.T) {
	res := convertString(t, "- hosts: all\n  tasks:\n    - package: {name: nginx, update_cache: true}\n")
	if hcl := string(res.HCL); res.Converted != 1 || !strings.Contains(hcl, "except on Arch Linux") {
		t.Errorf("converted %d:\n%s", res.Converted, hcl)
	}
	res = convertString(t, "- hosts: all\n  tasks:\n    - apt: {name: nginx, update_cache: true}\n")
	if strings.Contains(string(res.HCL), "Arch") {
		t.Errorf("apt's note names Arch:\n%s", res.HCL)
	}
}
