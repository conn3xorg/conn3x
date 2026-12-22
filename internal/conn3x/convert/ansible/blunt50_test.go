// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Rescan 50's routes: a raw block, a span that puts text beside a value
// (cred ~ '@h', format, join), a span that's only a literal beside a
// literal secret, a looped include_role's item, and a chain of vars
// deeper than a few rounds. Every secret must stay out, in a play and,
// where it has one, under -role.
func TestSecretPathsRescan50(t *testing.T) {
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
		"r/r_raw13_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"echo {%- raw -%}{{{%- endraw -%} ; lftp {{ cred }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_raw13_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"echo {%- raw -%}{{{%- endraw -%} ; lftp {{ cred }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_raw15_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"echo {% raw %}{{ ( {% endraw %} ; lftp {{ cred }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_raw15_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"echo {% raw %}{{ ( {% endraw %} ; lftp {{ cred }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_raw1_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"echo {% raw %}{{{% endraw %} ; lftp {{ cred }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_raw1_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"echo {% raw %}{{{% endraw %} ; lftp {{ cred }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_raw2_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"echo {% raw %}{#{% endraw %} ; lftp {{ cred }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_raw2_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"echo {% raw %}{#{% endraw %} ; lftp {{ cred }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_raw5_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"echo {% raw %}{{{% endraw %} ; lftp admin:{{ sfx }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_raw5_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"echo {% raw %}{{{% endraw %} ; lftp admin:{{ sfx }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s10_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"sshpass {{ '-p' }} ZZS3cr_x ssh h\"\n          args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s10_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"sshpass {{ '-p' }} ZZS3cr_x ssh h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s10_cog_role": {
			"roles/r/defaults/main.yml": "dbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"sshpass {{ '-p' }} ZZS3cr_x ssh h\"\n  args: {creates: /x}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s10_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"sshpass {{ '-p' }} ZZS3cr_x ssh h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s10_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"sshpass {{ '-p' }} ZZS3cr_x ssh h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s10_shn_role": {
			"roles/r/defaults/main.yml": "dbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"sshpass {{ '-p' }} ZZS3cr_x ssh h\"\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s11_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp {{ cred }}{{ '@' }}h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s11_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp {{ cred }}{{ '@' }}h\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s11_cog_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp {{ cred }}{{ '@' }}h\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s11_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ cred }}{{ '@' }}h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s11_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ cred }}{{ '@' }}h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s11_shn_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp {{ cred }}{{ '@' }}h\"\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s12_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp {{ cred + '@' + dbhost }}\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s12_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp {{ cred + '@' + dbhost }}\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s12_cog_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp {{ cred + '@' + dbhost }}\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s12_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ cred + '@' + dbhost }}\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s12_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ cred + '@' + dbhost }}\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s12_shn_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp {{ cred + '@' + dbhost }}\"\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s13_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp {{ '%s@h' | format(cred) }}\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s13_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp {{ '%s@h' | format(cred) }}\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s13_cog_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp {{ '%s@h' | format(cred) }}\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s13_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ '%s@h' | format(cred) }}\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s13_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ '%s@h' | format(cred) }}\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s13_shn_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp {{ '%s@h' | format(cred) }}\"\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s14_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp {{ [cred, 'h'] | join('@') }}\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s14_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp {{ [cred, 'h'] | join('@') }}\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s14_cog_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp {{ [cred, 'h'] | join('@') }}\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s14_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ [cred, 'h'] | join('@') }}\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s14_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ [cred, 'h'] | join('@') }}\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s14_shn_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp {{ [cred, 'h'] | join('@') }}\"\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s17_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp {{ who ~ ':' ~ sfx ~ '@h' }}\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s17_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: t\n      command: \"lftp {{ who ~ ':' ~ sfx ~ '@h' }}\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s17_cog_role": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\nwho: \"admin\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp {{ who ~ ':' ~ sfx ~ '@h' }}\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s17_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ who ~ ':' ~ sfx ~ '@h' }}\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s17_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n    who: \"admin\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ who ~ ':' ~ sfx ~ '@h' }}\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s17_shn_role": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\nwho: \"admin\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp {{ who ~ ':' ~ sfx ~ '@h' }}\"\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s19_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"curl {{ '-u ' ~ cred }} https://h/\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s19_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"curl {{ '-u ' ~ cred }} https://h/\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s19_cog_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"curl {{ '-u ' ~ cred }} https://h/\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s19_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"curl {{ '-u ' ~ cred }} https://h/\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s19_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"curl {{ '-u ' ~ cred }} https://h/\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s19_shn_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"curl {{ '-u ' ~ cred }} https://h/\"\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s1_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp {{ cred ~ '@h' }}\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s1_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp {{ cred ~ '@h' }}\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s1_cog_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp {{ cred ~ '@h' }}\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s1_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ cred ~ '@h' }}\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s1_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    cred: \"admin:ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ cred ~ '@h' }}\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s1_shn_role": {
			"roles/r/defaults/main.yml": "cred: \"admin:ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp {{ cred ~ '@h' }}\"\n- name: use\n  file: {path: \"/srv/{{ cred }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s2_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp {{ 'admin:' ~ sfx }}@h\"\n          args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s2_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      command: \"lftp {{ 'admin:' ~ sfx }}@h\"\n      args: {creates: /x}\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s2_cog_role": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp {{ 'admin:' ~ sfx }}@h\"\n  args: {creates: /x}\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s2_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ 'admin:' ~ sfx }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s2_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n    sfx: \"ZZS3cr_x\"\n  tasks:\n    - name: t\n      shell: \"lftp {{ 'admin:' ~ sfx }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ sfx }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s2_shn_role": {
			"roles/r/defaults/main.yml": "sfx: \"ZZS3cr_x\"\ndbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp {{ 'admin:' ~ sfx }}@h\"\n- name: use\n  file: {path: \"/srv/{{ sfx }}\", state: directory}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s4_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp {{ 'admin:' }}ZZS3cr_x@h\"\n          args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s4_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"lftp {{ 'admin:' }}ZZS3cr_x@h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s4_cog_role": {
			"roles/r/defaults/main.yml": "dbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp {{ 'admin:' }}ZZS3cr_x@h\"\n  args: {creates: /x}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s4_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp {{ 'admin:' }}ZZS3cr_x@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s4_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"lftp {{ 'admin:' }}ZZS3cr_x@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s4_shn_role": {
			"roles/r/defaults/main.yml": "dbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp {{ 'admin:' }}ZZS3cr_x@h\"\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s5_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp admin{{ ':' }}ZZS3cr_x@h\"\n          args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s5_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"lftp admin{{ ':' }}ZZS3cr_x@h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s5_cog_role": {
			"roles/r/defaults/main.yml": "dbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp admin{{ ':' }}ZZS3cr_x@h\"\n  args: {creates: /x}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s5_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp admin{{ ':' }}ZZS3cr_x@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s5_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"lftp admin{{ ':' }}ZZS3cr_x@h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s5_shn_role": {
			"roles/r/defaults/main.yml": "dbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp admin{{ ':' }}ZZS3cr_x@h\"\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s6_cog_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          command: \"lftp admin:ZZS3cr_x{{ '@' }}h\"\n          args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s6_cog_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      command: \"lftp admin:ZZS3cr_x{{ '@' }}h\"\n      args: {creates: /x}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s6_cog_role": {
			"roles/r/defaults/main.yml": "dbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  command: \"lftp admin:ZZS3cr_x{{ '@' }}h\"\n  args: {creates: /x}\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"r/r_s6_shn_blkk": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: b\n      delegate_to: other\n      block:\n        - name: t\n          shell: \"lftp admin:ZZS3cr_x{{ '@' }}h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s6_shn_pvar": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - name: t\n      shell: \"lftp admin:ZZS3cr_x{{ '@' }}h\"\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/r_s6_shn_role": {
			"roles/r/defaults/main.yml": "dbhost: db1\n",
			"roles/r/tasks/main.yml":    "- name: rt\n  shell: \"lftp admin:ZZS3cr_x{{ '@' }}h\"\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  roles:\n    - role: r\n",
		},
		"s/n_regex": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    cred: \"ZZS3cr_x\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: \"lftp {{ cred | regex_replace('^', 'admin:') }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ cred }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"tt/c_pv10": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    v1: \"admin:ZZS3cr_x\"\n    v2: \"{{ v1 }}\"\n    v3: \"{{ v2 }}\"\n    v4: \"{{ v3 }}\"\n    v5: \"{{ v4 }}\"\n    v6: \"{{ v5 }}\"\n    v7: \"{{ v6 }}\"\n    v8: \"{{ v7 }}\"\n    v9: \"{{ v8 }}\"\n    v10: \"{{ v9 }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: \"lftp {{ v10 }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ v1 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"tt/c_pv12": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    v1: \"admin:ZZS3cr_x\"\n    v2: \"{{ v1 }}\"\n    v3: \"{{ v2 }}\"\n    v4: \"{{ v3 }}\"\n    v5: \"{{ v4 }}\"\n    v6: \"{{ v5 }}\"\n    v7: \"{{ v6 }}\"\n    v8: \"{{ v7 }}\"\n    v9: \"{{ v8 }}\"\n    v10: \"{{ v9 }}\"\n    v11: \"{{ v10 }}\"\n    v12: \"{{ v11 }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: \"lftp {{ v12 }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ v1 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"tt/c_pv16": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    v1: \"admin:ZZS3cr_x\"\n    v2: \"{{ v1 }}\"\n    v3: \"{{ v2 }}\"\n    v4: \"{{ v3 }}\"\n    v5: \"{{ v4 }}\"\n    v6: \"{{ v5 }}\"\n    v7: \"{{ v6 }}\"\n    v8: \"{{ v7 }}\"\n    v9: \"{{ v8 }}\"\n    v10: \"{{ v9 }}\"\n    v11: \"{{ v10 }}\"\n    v12: \"{{ v11 }}\"\n    v13: \"{{ v12 }}\"\n    v14: \"{{ v13 }}\"\n    v15: \"{{ v14 }}\"\n    v16: \"{{ v15 }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: \"lftp {{ v16 }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ v1 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"tt/c_pv17": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    v1: \"admin:ZZS3cr_x\"\n    v2: \"{{ v1 }}\"\n    v3: \"{{ v2 }}\"\n    v4: \"{{ v3 }}\"\n    v5: \"{{ v4 }}\"\n    v6: \"{{ v5 }}\"\n    v7: \"{{ v6 }}\"\n    v8: \"{{ v7 }}\"\n    v9: \"{{ v8 }}\"\n    v10: \"{{ v9 }}\"\n    v11: \"{{ v10 }}\"\n    v12: \"{{ v11 }}\"\n    v13: \"{{ v12 }}\"\n    v14: \"{{ v13 }}\"\n    v15: \"{{ v14 }}\"\n    v16: \"{{ v15 }}\"\n    v17: \"{{ v16 }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: \"lftp {{ v17 }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ v1 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"tt/c_pv24": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    v1: \"admin:ZZS3cr_x\"\n    v2: \"{{ v1 }}\"\n    v3: \"{{ v2 }}\"\n    v4: \"{{ v3 }}\"\n    v5: \"{{ v4 }}\"\n    v6: \"{{ v5 }}\"\n    v7: \"{{ v6 }}\"\n    v8: \"{{ v7 }}\"\n    v9: \"{{ v8 }}\"\n    v10: \"{{ v9 }}\"\n    v11: \"{{ v10 }}\"\n    v12: \"{{ v11 }}\"\n    v13: \"{{ v12 }}\"\n    v14: \"{{ v13 }}\"\n    v15: \"{{ v14 }}\"\n    v16: \"{{ v15 }}\"\n    v17: \"{{ v16 }}\"\n    v18: \"{{ v17 }}\"\n    v19: \"{{ v18 }}\"\n    v20: \"{{ v19 }}\"\n    v21: \"{{ v20 }}\"\n    v22: \"{{ v21 }}\"\n    v23: \"{{ v22 }}\"\n    v24: \"{{ v23 }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: \"lftp {{ v24 }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ v1 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"tt/c_pv40": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    v1: \"admin:ZZS3cr_x\"\n    v2: \"{{ v1 }}\"\n    v3: \"{{ v2 }}\"\n    v4: \"{{ v3 }}\"\n    v5: \"{{ v4 }}\"\n    v6: \"{{ v5 }}\"\n    v7: \"{{ v6 }}\"\n    v8: \"{{ v7 }}\"\n    v9: \"{{ v8 }}\"\n    v10: \"{{ v9 }}\"\n    v11: \"{{ v10 }}\"\n    v12: \"{{ v11 }}\"\n    v13: \"{{ v12 }}\"\n    v14: \"{{ v13 }}\"\n    v15: \"{{ v14 }}\"\n    v16: \"{{ v15 }}\"\n    v17: \"{{ v16 }}\"\n    v18: \"{{ v17 }}\"\n    v19: \"{{ v18 }}\"\n    v20: \"{{ v19 }}\"\n    v21: \"{{ v20 }}\"\n    v22: \"{{ v21 }}\"\n    v23: \"{{ v22 }}\"\n    v24: \"{{ v23 }}\"\n    v25: \"{{ v24 }}\"\n    v26: \"{{ v25 }}\"\n    v27: \"{{ v26 }}\"\n    v28: \"{{ v27 }}\"\n    v29: \"{{ v28 }}\"\n    v30: \"{{ v29 }}\"\n    v31: \"{{ v30 }}\"\n    v32: \"{{ v31 }}\"\n    v33: \"{{ v32 }}\"\n    v34: \"{{ v33 }}\"\n    v35: \"{{ v34 }}\"\n    v36: \"{{ v35 }}\"\n    v37: \"{{ v36 }}\"\n    v38: \"{{ v37 }}\"\n    v39: \"{{ v38 }}\"\n    v40: \"{{ v39 }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: \"lftp {{ v40 }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ v1 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"tt/c_pv9": {
			"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    v1: \"admin:ZZS3cr_x\"\n    v2: \"{{ v1 }}\"\n    v3: \"{{ v2 }}\"\n    v4: \"{{ v3 }}\"\n    v5: \"{{ v4 }}\"\n    v6: \"{{ v5 }}\"\n    v7: \"{{ v6 }}\"\n    v8: \"{{ v7 }}\"\n    v9: \"{{ v8 }}\"\n  tasks:\n    - delegate_to: other\n      block:\n        - shell: \"lftp {{ v9 }}@h\"\n    - name: use\n      file: {path: \"/srv/{{ v1 }}\", state: directory}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
		},
		"r/e4_incrole_loop": {
			"roles/r/defaults/main.yml": "cred: \"\"\n",
			"roles/r/tasks/main.yml":    "- name: x\n  shell: lftp {{ cred }}@h\n",
			"site.yml":                  "- hosts: web\n  gather_facts: false\n  vars:\n    plainv: plainvalue\n    dbhost: db1.example\n  tasks:\n    - include_role: {name: r}\n      loop: [\"admin:ZZS3cr_x\"]\n      loop_control: {loop_var: cred}\n    - name: ctl\n      file: {path: \"/opt/{{ plainv }}\", state: directory}\n",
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
	for _, v := range []string{"echo {% raw %}{{{% endraw %} ; lftp x@h", "lftp {{ 'admin:' }}ZZS3cr_x@h", "sshpass {{ '-p' }} ZZS3cr_x ssh h"} {
		if textGate([]string{v}) == "" {
			t.Errorf("textGate(%q) = \"\"", v)
		}
	}
}
