// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"
)

// roleDefaults is a role's defaults/main.yml as the caller would set
// them: a test that runs a circuit sets the values the structural rule
// withholds (#2220) itself, as its caller would. Text and numbers are
// strings, a list a list of them.
func roleDefaults(t *testing.T, dir string) map[string]cty.Value {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "defaults", "main.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	out := map[string]cty.Value{}
	str := func(v any) cty.Value {
		switch v := v.(type) {
		case string:
			return cty.StringVal(v)
		case int:
			return cty.StringVal(itoa(v))
		}
		return cty.NullVal(cty.String)
	}
	for k, v := range m {
		if l, ok := v.([]any); ok {
			if len(l) == 0 {
				out[k] = cty.ListValEmpty(cty.String)
				continue
			}
			var vs []cty.Value
			for _, e := range l {
				vs = append(vs, str(e))
			}
			out[k] = cty.ListVal(vs)
			continue
		}
		out[k] = str(v)
	}
	return out
}

func itoa(i int) string {
	b, _ := yaml.Marshal(i)
	return string(b[:len(b)-1])
}
