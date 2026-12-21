// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

func TestConvertZFS(t *testing.T) {
	for name, c := range map[string]struct {
		task string
		want []string
	}{
		"the issue's task": {
			"community.general.zfs: {name: tank/data, state: present, extra_zfs_properties: {compression: lz4}}",
			[]string{"zfs_dataset {", `name = "tank/data"`, `properties = { compression = "lz4" }`, "zfs create does with its p flag"},
		},
		"booleans and sizes": {
			"zfs: {name: tank/data, state: present, extra_zfs_properties: {atime: off, exec: yes, recordsize: 1M, quota: 0x10, 'com.example:x': 'yes'}}",
			[]string{`atime = "off"`, `exec = "on"`, `recordsize = "1M"`, `quota = "16"`, `"com.example:x" = "yes"`},
		},
		"a volume": {
			"zfs: {name: tank/vm/disk, state: present, extra_zfs_properties: {volsize: 32G, volblocksize: 16K}}",
			[]string{`type = "volume"`, `volsize = "32G"`, `properties = { volblocksize = "16K" }`},
		},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - name: zfs\n      "+c.task+"\n")
		hcl := strings.Join(strings.Fields(string(res.HCL)), " ")
		if res.Converted != 1 {
			t.Errorf("%s: converted %d, review %+v", name, res.Converted, res.Review)
		}
		for _, w := range c.want {
			if !strings.Contains(hcl, w) {
				t.Errorf("%s: want %s in:\n%s", name, w, res.HCL)
			}
		}
	}
	for task, reason := range map[string]string{
		"{name: tank/data, state: absent}":                                               `state "absent"`,
		"{name: tank/clone, state: present, origin: tank/data@snap}":                     "origin",
		"{name: tank/data@snap, state: present}":                                         "snapshot",
		"{name: '-r/data', state: present}":                                              "pool/dataset",
		"{name: tank/data, state: present, extra_zfs_properties: {keylocation: prompt}}": "keylocation",
		"{name: tank/data, state: present, extra_zfs_properties: '{{ props }}'}":         "expression",
		"{name: tank/data, state: present, extra_zfs_properties: {Bad: x}}":              "property name",
		"{name: tank/data, state: present, extra_zfs_properties: {atime: ~}}":            "one value",
	} {
		res := convertString(t, "- hosts: all\n  vars: {props: {}}\n  tasks:\n    - name: zfs\n      community.general.zfs: "+task+"\n")
		if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, reason) {
			t.Errorf("%s: converted %d, review %+v", task, res.Converted, res.Review)
		}
	}
}
