// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

func TestConvertWinVolume(t *testing.T) {
	const pair = `
    - name: Partition the data disk
      ansible.windows.win_partition: {disk_number: 1, drive_letter: d, partition_size: -1}
    - name: Format it
      ansible.windows.win_format: {drive_letter: D, file_system: refs, new_label: Data, allocation_unit_size: 65536}
`
	res := convertString(t, "- hosts: all\n  tasks:"+pair)
	hcl := string(res.HCL)
	if res.Converted != 2 || len(res.Review) != 0 {
		t.Fatalf("converted %d, review %+v:\n%s", res.Converted, res.Review, hcl)
	}
	for _, w := range []string{"windows_volume {", "disk_number          = 1", `drive_letter         = "D"`, `file_system          = "ReFS"`, `label                = "Data"`,
		"allocation_unit_size = 65536", "Set disk_unique_id", `formats D:, which the windows_volume step above does`} {
		if !strings.Contains(hcl, w) {
			t.Errorf("no %q in:\n%s", w, hcl)
		}
	}
	// NTFS, Ansible's default, is the step's too.
	res = convertString(t, "- hosts: all\n  tasks:\n    - win_partition: {disk_number: 2, drive_letter: E, partition_size: -1, state: present}\n    - win_format: {drive_letter: E}\n")
	if res.Converted != 2 || strings.Contains(string(res.HCL), "file_system") {
		t.Errorf("default file system: %d\n%s", res.Converted, res.HCL)
	}

	for name, c := range map[string]struct {
		tasks     string
		converted int
		reason    string
	}{
		"partition alone":    {"    - win_partition: {disk_number: 1, drive_letter: D, partition_size: -1}\n", 0, "makes a partition without formatting it"},
		"format alone":       {"    - win_format: {drive_letter: D, file_system: ntfs}\n", 0, "never formats a volume that already has a file system"},
		"initialize":         {"    - win_initialize_disk: {disk_number: 1}\n", 0, "initializes a disk by itself"},
		"other letter":       {"    - win_partition: {disk_number: 1, drive_letter: D, partition_size: -1}\n    - win_format: {drive_letter: E}\n", 0, "makes a partition without formatting it"},
		"sized":              {"    - win_partition: {disk_number: 1, drive_letter: D, partition_size: 10 GiB}\n    - win_format: {drive_letter: D}\n", 0, "makes a partition without formatting it"},
		"forced format":      {"    - win_partition: {disk_number: 1, drive_letter: D, partition_size: -1}\n    - win_format: {drive_letter: D, force: true}\n", 0, "makes a partition without formatting it"},
		"format with a when": {"    - win_partition: {disk_number: 1, drive_letter: D, partition_size: -1}\n    - win_format: {drive_letter: D}\n      when: x\n", 0, "makes a partition without formatting it"},
		"exFAT":              {"    - win_partition: {disk_number: 1, drive_letter: D, partition_size: -1}\n    - win_format: {drive_letter: D, file_system: exfat}\n", 0, "windows_volume makes NTFS or ReFS"},
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n"+c.tasks)
		if res.Converted != c.converted || len(res.Review) == 0 || !strings.Contains(res.Review[0].Reason, c.reason) {
			t.Errorf("%s: converted %d, review %+v", name, res.Converted, res.Review)
		}
	}
	// A partition that stays for review takes its format task with it.
	res = convertString(t, "- hosts: all\n  tasks:\n    - win_partition: {disk_number: 1, drive_letter: D, partition_size: -1}\n    - win_format: {drive_letter: D, file_system: fat32}\n")
	if res.Converted != 0 || len(res.Review) != 2 || !strings.Contains(res.Review[1].Reason, "that task stays for review") {
		t.Errorf("unconverted pair: %d %+v", res.Converted, res.Review)
	}
}
