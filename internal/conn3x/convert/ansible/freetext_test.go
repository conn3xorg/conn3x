// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"strings"
	"testing"
)

// The structural rule (#2220): a value free text reads is never written,
// and one only structured arguments read still is. A literal flag on a
// later line of a command, one split by a Jinja comment, and a block's
// loop key aren't echoed either (rescan 54).
func TestStructuralRule(t *testing.T) {
	play := func(tasks string) Result {
		t.Helper()
		dir := writeRole(t, map[string]string{"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    opts: ZZSpw\n    port: \"8080\"\n  tasks:\n" + tasks})
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := play("    - shell: \"run --name {{ opts }}\"\n    - file: {path: \"/opt/{{ port }}\", state: directory}\n")
	leaks(t, res, "ZZS")
	if !strings.Contains(string(res.HCL), `"/opt/8080"`) {
		t.Errorf("a structured value was withheld:\n%s", res.HCL)
	}
	for name, tasks := range map[string]string{
		"expect on two lines": "    - expect:\n        command: |\n          mysql --host=db\n          -u root -p ZZSlit app\n        responses: {x: y}\n",
		"a comment in a flag": "    - shell: \"mysql -u root -{# #}p ZZSlit app\"\n",
		"a block's dict loop": "    - delegate_to: other\n      block:\n        - shell: lftp {{ item.key }}{{ item.value }}h\n          with_dict: {\"admin:ZZSlit\": \"@\"}\n",
		"a loop's items":      "    - shell: \"echo {{ item }}\"\n      loop: [ZZSlit]\n",
	} {
		t.Run(name, func(t *testing.T) { leaks(t, play(tasks), "ZZS") })
	}
}
