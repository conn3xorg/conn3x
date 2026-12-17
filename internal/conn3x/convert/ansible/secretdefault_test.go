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
			defaults: "app_token: [tokaaa111, tokbbb222]\n",
			task:     "- name: gone\n  file: {path: \"/tmp/{{ item }}\", state: absent}\n  loop: \"{{ app_token }}\"\n",
			secret:   "tokaaa111",
		},
		"number no_log": {
			defaults: "rhsm_key: 770077\n",
			task:     "- name: register\n  no_log: true\n  community.general.redhat_subscription: {activationkey: \"{{ rhsm_key }}\", org_id: '1'}\n",
			secret:   "770077", variable: "rhsm_key",
		},
		"built from defaults": {
			defaults: "sfx: a\napp_password: \"ZZS1{{ sfx }}\"\n",
			task:     "- name: l\n  lineinfile: {path: /etc/x, line: \"d={{ app_password }}\"}\n",
			secret:   "ZZS1", variable: "app_password",
		},
		"built from defaults, secret text": {
			defaults: "db_host: h\napp_dsn: \"postgres://admin:ZZS1pwx@{{ db_host }}/x\"\n",
			task:     "- name: l\n  lineinfile: {path: /etc/x, line: \"d={{ app_dsn }}\"}\n",
			secret:   "ZZS1", variable: "app_dsn",
		},
		"list with Jinja": {
			defaults: "sfx: a\napp_token: [\"ZZS1{{ sfx | upper }}\"]\n",
			secret:   "ZZS1",
		},
		"object a when reads": {
			defaults: "app_conf: {user: app, password: ZZS1}\n",
			task:     "- name: gone\n  file: {path: /tmp/x, state: absent}\n  when: app_conf.user == 'app'\n",
			secret:   "ZZS1",
		},
		"list of maps a when counts": {
			defaults: "app_users:\n  - {name: a, password: ZZS1}\n",
			task:     "- name: gone\n  file: {path: /tmp/x, state: absent}\n  when: app_users | length > 0\n",
			secret:   "ZZS1",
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
			if tc.task == "" {
				tc.task = "- name: gone\n  file: {path: /tmp/x, state: absent}\n"
			}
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
			if readme := string(res.Files["README.md"]); !strings.Contains(readme, "| `"+tc.variable+"` | (secret: set it yourself) |") || !strings.Contains(readme, "  "+tc.variable+" = var."+tc.variable+"\n") {
				t.Errorf("README:\n%s", res.Files["README.md"])
			}
		})
	}
}

// A default named like a secret keeps its value when its last word isn't
// a secret's or its text plainly isn't one; a template's name keeps its
// value too (#2190).
func TestRoleSecretDefaultKept(t *testing.T) {
	const defaults = `ssl_private_key_path: /etc/ssl/private/site.key
pip_token_file: /etc/pip/token
postgresql_auth_method: scram-sha-256
password_hash_algorithm: sha512
api_token_header: X-Auth-Token
token_endpoint: "https://example.com/oauth/token"
docker_apt_gpg_key: "https://download.docker.com/linux/ubuntu/gpg"
nginx_server_tokens: "on"
mysql_root_password: ""
win_key: 'C:\keys\a.pem'
app_key: app.conf.j2
grafana_admin_password: admin
`
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml":     defaults,
		"templates/app.conf.j2": "a\n",
		"tasks/main.yml":        "- name: conf\n  template: {src: \"{{ app_key }}\", dest: /etc/app.conf}\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	vars := string(res.Files["variables.tf"])
	for _, line := range strings.Split(strings.TrimSpace(defaults), "\n") {
		k := line[:strings.Index(line, ":")]
		v := vars[strings.Index(vars, `variable "`+k+`"`):]
		v = v[:strings.Index(v, "\n}")]
		if has := strings.Contains(v, "\n  default "); has != (k != "grafana_admin_password") {
			t.Errorf("default kept %v:\n%s", has, v)
		}
	}
}

// Names and text at the edges of the rule: a trailing number isn't the
// last word, and text that only starts like a path, or a token's URL, is
// still a secret (#2190).
func TestRoleSecretDefaultEdges(t *testing.T) {
	const defaults = `db_password_1: ZZS1
app_password: "/ZZS3x9"
app_token: "~ZZS4"
app_secret: "./ZZS5"
slack_token: "https://hooks.slack.com/services/T0/B0/ZZS6"
app_key: 'C:\ZZS15'
`
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": defaults,
		"tasks/main.yml":    "- name: gone\n  file: {path: /tmp/x, state: absent}\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	for f, b := range res.Files {
		if strings.Contains(string(b), "ZZS") {
			t.Errorf("%s holds a secret:\n%s", f, b)
		}
	}
}

// A secret the role sets for each OS family in vars/, over its default,
// stays out of the circuit: the task goes to review (#2190).
func TestRoleSecretPerFamily(t *testing.T) {
	for name, redhat := range map[string]string{"default stands for one": "other: 1\n", "both set": "db_password: ZZS3\n"} {
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{
				"defaults/main.yml": "db_password: ZZS1\n",
				"vars/Debian.yml":   "db_password: ZZS2\n",
				"vars/RedHat.yml":   redhat,
				"tasks/main.yml":    "- include_vars: \"{{ ansible_os_family }}.yml\"\n- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ db_password }}\"}\n",
			}))
			if err != nil {
				t.Fatal(err)
			}
			for f, b := range res.Files {
				if strings.Contains(string(b), "ZZS") {
					t.Errorf("%s holds a secret:\n%s", f, b)
				}
			}
			if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "a secret the role sets for each OS family") {
				t.Errorf("review %+v", res.Review)
			}
		})
	}
}
