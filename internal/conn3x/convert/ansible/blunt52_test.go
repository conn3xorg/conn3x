// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Rescan 52's routes: a var whose Jinja reads a plain word, as
// cred: "admin:{{ p }}" with p a plain word, bound by vars, set_fact, a
// role call, include_vars or a loop; and a password flag a var fills in
// further than the window from mysql, useradd or login on its line.
// Every secret must stay out, in a play and, where it has one, under
// -role.
func TestSecretPathsRescan52(t *testing.T) {
	t.Setenv("ANSIBLE_NO_LOG", "")
	t.Setenv("ANSIBLE_CONFIG", "")
	t.Setenv("ANSIBLE_FACTS_MODULES", "")
	t.Setenv("ANSIBLE_INVENTORY", "")
	secretTok := regexp.MustCompile(`ZZS[A-Za-z0-9_$-]*|glpat-[A-Za-z0-9_-]+|ghp_[A-Za-z0-9]+`)
	tokens := func(files map[string]string) []string {
		seen := map[string]bool{}
		for p, src := range files {
			if strings.Contains(p, "/files/") || strings.Contains(p, "/templates/") {
				continue
			}
			for _, tok := range secretTok.FindAllString(src, -1) {
				seen[tok] = true
			}
		}
		var out []string
		for tok := range seen {
			out = append(out, tok)
		}
		return out
	}
	for name, files := range map[string]map[string]string{
		"bC1/k01_two_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    u: admin\n    p: ZZS3cr0x\n    cred: \"{{ u }}:{{ p }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC1/k01_two_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    u: admin\n    p: ZZS3cr0x\n    cred: \"{{ u }}:{{ p }}\"\n  tasks:\n    - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC1/k01_two_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\nu: admin\np: ZZS3cr0x\ncred: \"{{ u }}:{{ p }}\"\n",
			"roles/r/tasks/main.yml":    "- delegate_to: other\n  block:\n    - shell: lftp {{ cred }}@h\n- name: use\n  file: {path: \"/srv/{{ p }}\", state: directory}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"bC1/k02_one_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    cred: \"admin:{{ p }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC1/k02_one_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    cred: \"admin:{{ p }}\"\n  tasks:\n    - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC1/k02_one_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\np: ZZS3cr0x\ncred: \"admin:{{ p }}\"\n",
			"roles/r/tasks/main.yml":    "- delegate_to: other\n  block:\n    - shell: lftp {{ cred }}@h\n- name: use\n  file: {path: \"/srv/{{ p }}\", state: directory}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"bC1/k03_one_curl_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    cred: \"admin:{{ p }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: curl {{ cred }}@h/x\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC1/k03_one_curl_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    cred: \"admin:{{ p }}\"\n  tasks:\n    - shell: curl {{ cred }}@h/x\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC1/k03_one_curl_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\np: ZZS3cr0x\ncred: \"admin:{{ p }}\"\n",
			"roles/r/tasks/main.yml":    "- delegate_to: other\n  block:\n    - shell: curl {{ cred }}@h/x\n- name: use\n  file: {path: \"/srv/{{ p }}\", state: directory}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"bC1/k04_url_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    hostpart: \"{{ p }}@db.internal\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: psql postgres://admin:{{ hostpart }}/app\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC1/k04_url_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    hostpart: \"{{ p }}@db.internal\"\n  tasks:\n    - shell: psql postgres://admin:{{ hostpart }}/app\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC1/k04_url_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\np: ZZS3cr0x\nhostpart: \"{{ p }}@db.internal\"\n",
			"roles/r/tasks/main.yml":    "- delegate_to: other\n  block:\n    - shell: psql postgres://admin:{{ hostpart }}/app\n- name: use\n  file: {path: \"/srv/{{ p }}\", state: directory}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"bC2/g01_setfact": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n  tasks:\n    - set_fact:\n        cred: \"admin:{{ p }}\"\n    - delegate_to: other\n      block:\n        - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC2/g02_taskvars": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ cred }}@h\n          vars:\n            cred: \"admin:{{ p }}\"\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC2/g04_roleparam": {
			"roles/r/tasks/main.yml": "- delegate_to: other\n  block:\n    - shell: lftp {{ cred }}@h\n",
			"site.yml":               "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n  roles:\n    - {role: r, cred: \"admin:{{ p }}\"}\n  tasks:\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC2/g05_loopitem": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    target: \"{{ item }}@h\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp admin:{{ target }}\n          loop: [\"ZZS3cr0x\"]\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC2/g06_loop_tpl": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ item }}@h\n          loop: [\"admin:{{ p }}\"]\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC2/g07_incvars": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n  tasks:\n    - include_vars: v.yml\n    - delegate_to: other\n      block:\n        - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"v.yml":    "cred: \"admin:{{ p }}\"\n",
		},
		"bC2/g08_filter": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    cred: \"admin:{{ p | trim }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC2/g09_default": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    cred: \"admin:{{ pw | default(p) }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: lftp {{ cred }}@h\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bC2/g10_incparam": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n  tasks:\n    - include_tasks: x.yml\n      vars:\n        cred: \"admin:{{ p }}\"\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"x.yml":    "- delegate_to: other\n  block:\n    - shell: lftp {{ cred }}@h\n",
		},
		"bW1/w09_mysql_clean_long_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    auth: \"-u root -p ZZS3cr0x\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: mysql --host=db01.internal.example.com --port=3306 --protocol=TCP --default-character-set=utf8mb4 --connect-timeout=10 --batch --skip-column-names --max-allowed-packet=64M --net-buffer-length=1M --ssl-mode=VERIFY_IDENTITY --ssl-ca=/etc/pki/tls/certs/internal-ca-bundle.pem --init-command=\"SET SESSION wait_timeout=600\" {{ auth }} app\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bW1/w09_mysql_clean_long_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    auth: \"-u root -p ZZS3cr0x\"\n  tasks:\n    - shell: mysql --host=db01.internal.example.com --port=3306 --protocol=TCP --default-character-set=utf8mb4 --connect-timeout=10 --batch --skip-column-names --max-allowed-packet=64M --net-buffer-length=1M --ssl-mode=VERIFY_IDENTITY --ssl-ca=/etc/pki/tls/certs/internal-ca-bundle.pem --init-command=\"SET SESSION wait_timeout=600\" {{ auth }} app\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bW1/w09_mysql_clean_long_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\np: ZZS3cr0x\nauth: \"-u root -p ZZS3cr0x\"\n",
			"roles/r/tasks/main.yml":    "- delegate_to: other\n  block:\n    - shell: mysql --host=db01.internal.example.com --port=3306 --protocol=TCP --default-character-set=utf8mb4 --connect-timeout=10 --batch --skip-column-names --max-allowed-packet=64M --net-buffer-length=1M --ssl-mode=VERIFY_IDENTITY --ssl-ca=/etc/pki/tls/certs/internal-ca-bundle.pem --init-command=\"SET SESSION wait_timeout=600\" {{ auth }} app\n- name: use\n  file: {path: \"/srv/{{ p }}\", state: directory}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"bW1/w10_mysql_sql_first_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    auth: \"-u root -p ZZS3cr0x\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: mysql -e \"INSERT INTO app.settings (name, value, updated_at) VALUES ('maintenance_window', 'sunday 02:00-04:00 UTC', NOW()) ON DUPLICATE KEY UPDATE value = VALUES(value), updated_at = VALUES(updated_at); INSERT INTO app.audit (actor, action) VALUES ('ansible', 'settings refresh from the nightly play');\" {{ auth }} app\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bW1/w10_mysql_sql_first_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    auth: \"-u root -p ZZS3cr0x\"\n  tasks:\n    - shell: mysql -e \"INSERT INTO app.settings (name, value, updated_at) VALUES ('maintenance_window', 'sunday 02:00-04:00 UTC', NOW()) ON DUPLICATE KEY UPDATE value = VALUES(value), updated_at = VALUES(updated_at); INSERT INTO app.audit (actor, action) VALUES ('ansible', 'settings refresh from the nightly play');\" {{ auth }} app\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bW1/w10_mysql_sql_first_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\np: ZZS3cr0x\nauth: \"-u root -p ZZS3cr0x\"\n",
			"roles/r/tasks/main.yml":    "- delegate_to: other\n  block:\n    - shell: mysql -e \"INSERT INTO app.settings (name, value, updated_at) VALUES ('maintenance_window', 'sunday 02:00-04:00 UTC', NOW()) ON DUPLICATE KEY UPDATE value = VALUES(value), updated_at = VALUES(updated_at); INSERT INTO app.audit (actor, action) VALUES ('ansible', 'settings refresh from the nightly play');\" {{ auth }} app\n- name: use\n  file: {path: \"/srv/{{ p }}\", state: directory}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
		"bW1/w12_mysql_270_blk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    auth: \"-u root -p ZZS3cr0x\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: mysql xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx {{ auth }} app\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bW1/w12_mysql_270_dir": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    p: ZZS3cr0x\n    auth: \"-u root -p ZZS3cr0x\"\n  tasks:\n    - shell: mysql xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx {{ auth }} app\n    - name: use\n      file: {path: \"/srv/{{ p }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"bW1/w12_mysql_270_role": {
			"roles/r/defaults/main.yml": "plainv: plainvalue\np: ZZS3cr0x\nauth: \"-u root -p ZZS3cr0x\"\n",
			"roles/r/tasks/main.yml":    "- delegate_to: other\n  block:\n    - shell: mysql xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx {{ auth }} app\n- name: use\n  file: {path: \"/srv/{{ p }}\", state: directory}\n- name: ctl\n  file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  roles:\n    - role: r\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			files, toks := freeTokens(t, files, tokens(files))
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, tok := range toks {
				leaks(t, res, tok)
			}
			if _, ok := files["roles/r/tasks/main.yml"]; ok {
				if res, err = ConvertRole(filepath.Join(dir, "roles", "r")); err != nil {
					t.Fatal(err)
				}
				for f := range res.Files {
					if strings.HasPrefix(f, "files/") || strings.HasPrefix(f, "templates/") {
						delete(res.Files, f)
					}
				}
				for _, tok := range toks {
					leaks(t, res, tok)
				}
			}
		})
	}
}
