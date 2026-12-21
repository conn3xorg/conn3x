// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

func TestConvertLUKSDevice(t *testing.T) {
	for name, c := range map[string]struct {
		task string
		want []string
	}{
		"keyfile": {
			"community.crypto.luks_device: {device: /dev/sdb, state: opened, name: data, keyfile: /root/k}",
			[]string{"luks_device {", `device = "/dev/sdb"`, `name = "data"`, `state = "opened"`, `key_file = "/root/k"`},
		},
		"passphrase": {
			"luks_device: {device: /dev/sdb, name: data, passphrase: '{{ pw }}'}",
			[]string{`state = "present"`, "passphrase_wo from an ephemeral variable"},
		},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - name: luks\n      "+c.task+"\n")
		hcl := string(res.HCL)
		if res.Converted != 1 {
			t.Errorf("%s: converted %d, review %+v", name, res.Converted, res.Review)
		}
		for _, w := range c.want {
			if !strings.Contains(strings.Join(strings.Fields(hcl), " "), w) {
				t.Errorf("%s: want %s in:\n%s", name, w, hcl)
			}
		}
		if strings.Contains(hcl, "hunter2") {
			t.Errorf("%s: the secret reached the output:\n%s", name, hcl)
		}
	}
	for task, reason := range map[string]string{
		"{device: /dev/sdb, name: data, state: absent, passphrase: '{{ pw }}'}":                       `state "absent"`,
		"{device: /dev/sdb, name: data, keyfile: /root/k, passphrase: '{{ pw }}'}":                    "both keyfile and passphrase",
		"{device: /dev/sdb, name: data}":                                                              "neither keyfile nor passphrase",
		"{device: /dev/sdb, passphrase: '{{ pw }}'}":                                                  "has no name",
		"{device: /dev/sdb, name: data, passphrase: '{{ pw }}', new_passphrase: '{{ pw }}'}":          "new_passphrase",
		"{device: /dev/sdb, name: 'da ta', passphrase: '{{ pw }}'}":                                   "/dev/mapper name",
		"{device: /dev/sdb, name: data, keyfile: '/root/k:/dev/x'}":                                   "key_file",
		"{device: /dev/sdb, name: data, passphrase: '{{ pw }}', remove_passphrase: '{{ pw }}', x: 1}": "remove_passphrase",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - name: luks\n      luks_device: "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("%s: converted %d, review %+v", task, res.Converted, res.Review)
		}
		if strings.Contains(string(res.HCL), "hunter") || len(res.Review) == 1 && strings.Contains(res.Review[0].Reason, "hunter") {
			t.Errorf("%s: the secret reached the output:\n%s", task, res.HCL)
		}
	}
}
