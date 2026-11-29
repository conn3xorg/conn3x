// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// An unquoted key that PyYAML reads as a bool or null under YAML 1.1 makes
// a list of maps not a plain one; quoted, it's text in both.
func TestMapListYAML11Keys(t *testing.T) {
	for src, want := range map[string]bool{
		"[{on: a}]":    false,
		"[{Off: a}]":   false,
		"[{YES: a}]":   false,
		"[{null: a}]":  false,
		`[{"on": a}]`:  true,
		"[{'yes': a}]": true,
		"[{only: a}]":  true,
		"[{name: on}]": false, // a value, which plainValue already refuses
		"[{note: a}]":  true,
	} {
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
			t.Fatal(err)
		}
		if _, _, ok := mapList(doc.Content[0]); ok != want {
			t.Errorf("mapList(%s) = %v, want %v", src, ok, want)
		}
	}
}
