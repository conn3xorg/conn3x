// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// A text default read through Jinja's int filter, whole or its part
// before a separator, as solr tests its major version.
func TestIntWhen(t *testing.T) {
	r := &role{defaults: map[string]*roleDefault{"v": {value: "9.11.0"}, "n": {value: "5", number: true}, "b": {value: "true", boolean: true}}, computed: map[string]string{}}
	split := `try(signum(tonumber(trimspace(split(".", var.v)[0]))) * floor(abs(tonumber(trimspace(split(".", var.v)[0])))), 0)`
	whole := `try(signum(tonumber(trimspace(var.v))) * floor(abs(tonumber(trimspace(var.v)))), 0)`
	for cond, want := range map[string]string{
		"v.split('.')[0]|int >= 5":    split + " >= 5",
		`v.split(".")[0] | int < -1`:  split + " < -1",
		"(v | int) == 9":              whole + " == 9",
		"v|int != 0":                  whole + " != 0",
		"v.split('.')[1]|int >= 5":    "", // [1] can be missing, and Ansible would stop
		"v.split('')[0]|int >= 5":     "", // Python refuses an empty separator
		"(v | int >= 5":               "",
		"v | int >= 5.5":              "",
		"n | int >= 5":                "", // a number default isn't text
		"b | int >= 1":                "",
		"missing | int >= 1":          "",
		"v.split('.')[0]|int >= v":    "",
		"v | int(base=16) >= 1":       "",
		"v.split('.')[0] | float > 1": "",
	} {
		if got := r.intWhen(&yaml.Node{Kind: yaml.ScalarNode, Value: cond}); got != want {
			t.Errorf("%s:\n got %s\nwant %s", cond, got, want)
		}
	}
}
