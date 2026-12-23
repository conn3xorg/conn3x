// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// withheld is the arguments a caller sets for the variables a converted
// role's circuit in circuitDir leaves without a default, each the value the
// role's defaults/main.yml or vars/main.yml gives it, the way a user sets them after
// conversion: convert ansible withholds every value free text reads
// (#2220, the structural rule). A name in set is the test's own, and
// stays as the test sets it.
func withheld(t *testing.T, roleDir, circuitDir string, set map[string]bool) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(circuitDir, "variables.tf"))
	if err != nil {
		t.Fatal(err)
	}
	// The role's defaults, its vars over them, as Ansible ranks them.
	defs := map[string]any{}
	for _, f := range []string{"defaults", "vars"} {
		raw, err := os.ReadFile(filepath.Join(roleDir, f, "main.yml"))
		if err != nil {
			continue
		}
		m := map[string]any{}
		if err := yaml.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		maps.Copy(defs, m)
	}
	hclText := strings.NewReplacer("${", "$${", "%{", "%%{")
	args := map[string]string{}
	for _, m := range variableBlock.FindAllStringSubmatch(string(b), -1) {
		name, body := m[1], m[2]
		v, ok := defs[name]
		if !ok || set[name] || strings.Contains(body, "\n  default ") {
			continue
		}
		if s, isStr := v.(string); isStr && strings.Contains(s, "{{") {
			continue // Jinja the role renders; a test sets its own
		}
		// YAML 1.1's yes and no, as Ansible reads them, for a bool.
		if s, isStr := v.(string); isStr && strings.Contains(body, "type        = bool") {
			v = slices.Contains([]string{"yes", "on", "true", "y"}, strings.ToLower(s))
		}
		j, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		args[name] = hclText.Replace(string(j))
	}
	var out strings.Builder
	for _, k := range slices.Sorted(maps.Keys(args)) {
		fmt.Fprintf(&out, "  %s = %s\n", k, args[k])
	}
	return out.String()
}

var variableBlock = regexp.MustCompile(`(?s)variable "([A-Za-z_][A-Za-z0-9_]*)" \{(.*?)\n\}`)
