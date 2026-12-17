// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
)

// A role default that holds a secret is never written out: not as a
// variable's default, not in the README, nor anywhere else (#2177).
func TestRoleSecretDefault(t *testing.T) {
	const vaulted = "!vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  62313365396662343061393464336163383764373764613633653634306231386433626436623361\n  6134333665353966363534333632666535333761666131620a663537646436643839616431373365\n"
	for name, tc := range map[string]struct {
		defaults, task, secret, variable string
	}{
		"no_log task": {
			defaults: "rhsm_key: hunter2\n",
			task:     "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ rhsm_key }}\", org_id: '1'}\n",
			secret:   "hunter2", variable: "rhsm_key",
		},
		"no_log mysql_user": {
			defaults: "app_db: hunter2\n",
			task:     "- name: user\n  no_log: true\n  mysql_user: {name: app, password: \"{{ app_db }}\"}\n",
			secret:   "hunter2", variable: "app_db",
		},
		"secret name": {
			defaults: "app_api_token: s3kr1tvalue\n",
			task:     "- name: gone\n  file: {path: /tmp/x, state: absent}\n",
			secret:   "s3kr1tvalue", variable: "app_api_token",
		},
		"secret value": {
			defaults: "app_url: \"https://admin:pw9xKq@db.example.com/app\"\n",
			task:     "- name: gone\n  file: {path: /tmp/x, state: absent}\n",
			secret:   "pw9xKq", variable: "app_url",
		},
		"vaulted": {
			defaults: "app_setting: " + vaulted,
			task:     "- name: gone\n  file: {path: /tmp/x, state: absent}\n",
			secret:   "62313365", // left out as a comment, as before
		},
		"secret list": {
			defaults: "app_tokens: [tokaaa111, tokbbb222]\n",
			task:     "- name: gone\n  file: {path: \"/tmp/{{ item }}\", state: absent}\n  loop: \"{{ app_tokens }}\"\n",
			secret:   "tokaaa111",
		},
		"secret key in a list of maps": {
			defaults: "app_users:\n  - {name: app, password: tokaaa111}\n",
			task:     "- name: users\n  user: {name: \"{{ item.name }}\"}\n  loop: \"{{ app_users }}\"\n",
			secret:   "tokaaa111",
		},
		"vaulted secret name": {
			defaults: "app_password: " + vaulted,
			task:     "- name: gone\n  file: {path: /tmp/x, state: absent}\n",
			secret:   "62313365",
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{
				"defaults/main.yml": tc.defaults,
				"tasks/main.yml":    tc.task,
			}))
			if err != nil {
				t.Fatal(err)
			}
			for f, b := range res.Files {
				if strings.Contains(string(b), tc.secret) || strings.Contains(string(b), "ANSIBLE_VAULT") {
					t.Errorf("%s holds the secret:\n%s", f, b)
				}
			}
			for _, i := range append(res.Review, res.Notes...) {
				if strings.Contains(i.Reason, tc.secret) || strings.Contains(i.Task, tc.secret) {
					t.Errorf("an issue holds the secret: %+v", i)
				}
			}
			if tc.variable == "" {
				return
			}
			vars := string(res.Files["variables.tf"])
			i := strings.Index(vars, `variable "`+tc.variable+`"`)
			if i < 0 {
				t.Fatalf("no variable %s:\n%s", tc.variable, vars)
			}
			v := vars[i:]
			v = v[:strings.Index(v, "\n}")]
			if strings.Contains(v, "\n  default ") {
				t.Errorf("the variable has a default:\n%s", v)
			}
			if !strings.Contains(string(res.Files["README.md"]), "| `"+tc.variable+"` | (secret: set it yourself) |") {
				t.Errorf("README:\n%s", res.Files["README.md"])
			}
		})
	}
}
