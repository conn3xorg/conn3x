// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// formatPairs finds each win_partition task that makes one partition
// filling a disk, followed right away by the win_format task for its drive
// letter. A windows_volume step partitions and formats together, so the
// format task folds into the step made from the partition task.
func (c *converter) formatPairs(tasks []taskAt) {
	c.formatFolded, c.formatFor = map[*yaml.Node]string{}, map[*yaml.Node]map[string]*yaml.Node{}
	for i := 0; i+1 < len(tasks); i++ {
		pt, ft := mapping(tasks[i].node), mapping(tasks[i+1].node)
		pmod, pargs := moduleOf(pt)
		fmod, fargs := moduleOf(ft)
		if pmod != "win_partition" || fmod != "win_format" || !onlyModule(pt, pmod) || !onlyModule(ft, fmod) {
			continue
		}
		letter := scalar(pargs["drive_letter"])
		if letter == "" || !strings.EqualFold(scalar(fargs["drive_letter"]), letter) ||
			!plainArgs(pargs, "disk_number", "drive_letter", "partition_size", "state", "gpt_type") ||
			!plainArgs(fargs, "drive_letter", "file_system", "new_label", "allocation_unit_size") ||
			pargs["disk_number"] == nil || scalar(pargs["partition_size"]) != "-1" ||
			(pargs["state"] != nil && scalar(pargs["state"]) != "present") ||
			(pargs["gpt_type"] != nil && scalar(pargs["gpt_type"]) != "basic_data") {
			continue
		}
		c.formatFolded[tasks[i+1].node] = strings.ToUpper(letter)
		c.formatFor[tasks[i].node] = fargs
	}
}

// onlyModule reports whether a task has nothing but a name, tags and its
// module: no condition, loop or register that would differ between two
// tasks folded into one step.
func onlyModule(t map[string]*yaml.Node, mod string) bool {
	for k := range t {
		if k != "name" && k != "tags" && k[strings.LastIndex(k, ".")+1:] != mod {
			return false
		}
	}
	return true
}

// plainArgs reports whether args sets only the allowed keys, each to one
// value with no variable in it.
func plainArgs(args map[string]*yaml.Node, allowed ...string) bool {
	for k, v := range args {
		if !slices.Contains(allowed, k) || v.Kind != yaml.ScalarNode || strings.Contains(v.Value, "{{") {
			return false
		}
	}
	return true
}

// settleFormat writes out a folded win_format task: a comment when the
// win_partition task before it became a step, or review when it didn't.
func (c *converter) settleFormat(cb *hclwrite.Body, t taskAt, converted bool) {
	name := hideName(scalar(mapping(t.node)["name"]))
	if !converted {
		c.issue(cb, name, t.node, "formats the volume the task before it makes; that task stays for review, so convert both together once it does")
		return
	}
	cb.AppendNewline()
	convert.Comment(cb, fmt.Sprintf("Task %q (%s line %d) formats %s:, which the windows_volume step above does.", name, t.file, t.node.Line, c.formatFolded[t.node]))
	c.res.Converted++
}

const volumeFold = "windows_volume brings a disk online, initializes it as GPT, partitions and formats it in one step; the converter folds a win_partition task with partition_size -1 and the win_format task right after it for the same drive_letter into one, when neither has a condition, loop or variable"

// winPartitionModule converts a win_partition task the win_format task after
// it folds into. Any other stays for review.
func winPartitionModule(in *input) ([]step, string) {
	if in.winFormat == nil {
		return nil, "makes a partition without formatting it; " + volumeFold
	}
	in.ignore("partition_size", "state", "gpt_type") // checked by formatPairs
	disk := in.number("disk_number")
	attrs := []attr{{key: "disk_number", val: disk.val}, s("drive_letter", strings.ToUpper(in.str("drive_letter")))}
	f := in.winFormat
	switch fs := strings.ToLower(scalar(f["file_system"])); fs {
	case "", "ntfs":
	case "refs":
		attrs = append(attrs, s("file_system", "ReFS"))
	default:
		return nil, fmt.Sprintf("formats it as %s; windows_volume makes NTFS or ReFS", scalar(f["file_system"]))
	}
	if l := f["new_label"]; l != nil {
		attrs = append(attrs, s("label", scalar(l)))
	}
	if a := f["allocation_unit_size"]; a != nil {
		n, err := strconv.ParseInt(scalar(a), 10, 64)
		if err != nil || n <= 0 {
			return nil, fmt.Sprintf("the win_format task's allocation_unit_size %q is not a whole number", scalar(a))
		}
		attrs = append(attrs, attr{key: "allocation_unit_size", val: cty.NumberIntVal(n)})
	}
	return one("windows_volume", attrs, "TODO(convert): Set disk_unique_id, from Get-Disk, in place of disk_number. Disk numbers can change when disks are added or the host reboots.")
}

func winFormatModule(in *input) ([]step, string) {
	return nil, "formats a volume by itself; " + volumeFold + ". windows_volume never formats a volume that already has a file system"
}

func winInitializeDiskModule(in *input) ([]step, string) {
	return nil, "initializes a disk by itself; " + volumeFold + ". Remove this task once those convert"
}
