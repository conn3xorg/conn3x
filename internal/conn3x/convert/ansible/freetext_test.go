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

// Rescan 55: each class of free text the rule missed. A play sets cred,
// whose value no output may hold, and each case reads it a way the
// rule didn't see: a lookup's argument, a URL-shaped structured
// argument, a play or role entry keyword, a bare condition, a call in a
// condition, a rendered file, a connection var, a literal in a loop's
// Jinja.
func TestStructuralRuleRescan55(t *testing.T) {
	const head = "- hosts: web\n  gather_facts: false\n  vars:\n    cred: ZZSpw\n"
	for name, tc := range map[string]struct{ play, tasks string }{
		"F-V1 lookup in a loop":       {tasks: "    - file: {path: /srv, state: directory}\n      loop: \"{{ lookup('pipe', 'lftp ' ~ cred ~ '@h').split() }}\"\n"},
		"F-V1 lookup in a var":        {tasks: "    - file: {path: \"/srv/{{ x }}\", state: directory}\n      vars:\n        x: \"{{ lookup('url', 'https://' ~ cred ~ '@h') }}\"\n"},
		"F-V1 lookup in an argument":  {tasks: "    - file: {path: \"/srv/{{ lookup('file', cred) }}\", state: directory}\n"},
		"F-V1 lookup in a name":       {tasks: "    - name: \"{{ lookup('pipe', 'echo ' ~ cred) }}\"\n      file: {path: /srv, state: directory}\n"},
		"F-V1 expandvars":             {tasks: "    - file: {path: \"{{ cred | expandvars }}\", state: directory}\n"},
		"F-A1 package URL":            {tasks: "    - package: {name: \"https://admin:{{ cred }}@h/x.rpm\"}\n"},
		"F-A1 package split URL":      {tasks: "    - dnf: {name: \"{{ scheme }}{{ cred }}@h/x.rpm\"}\n      vars: {scheme: \"https://admin:\"}\n"},
		"F-A1 rsync":                  {tasks: "    - synchronize: {src: /x, dest: \"admin@{{ cred }}:/y\"}\n"},
		"F-A1 libpq":                  {tasks: "    - postgresql_db: {name: app, db: \"postgresql://u:{{ cred }}@h/d\"}\n"},
		"F-A1 path with a colon":      {tasks: "    - file: {path: \"/x/{{ cred }}:y\", state: directory}\n"},
		"F-E1 play environment":       {play: "  environment: {FTP: \"{{ cred }}\"}\n", tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"F-E1 role entry environment": {play: "  roles:\n    - role: r\n      environment: {FTP: \"{{ cred }}\"}\n", tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"F-W1 bare when":              {tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n      when: lookup('pipe', 'lftp ' ~ cred ~ '@h')\n"},
		"F-W2 call in a when":         {tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n      when: (lookup)('items', cred)\n"},
		"F-W2 method call":            {tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n      when: cred.startswith('x')\n"},
		"F-T1 k8s template":           {tasks: "    - kubernetes.core.k8s: {template: missing.j2}\n    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"F-T1 ios_config src":         {tasks: "    - cisco.ios.ios_config: {src: missing.j2}\n    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"F-K1 become_flags":           {tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n      become_flags: \"-p {{ cred }}\"\n"},
		"F-K1 ssh args":               {play: "  roles:\n    - role: r\n      vars: {ansible_ssh_common_args: \"-o {{ cred }}\"}\n", tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"F-K1 user with an at":        {tasks: "    - file: {path: \"/srv/{{ cred }}\", state: directory}\n      vars: {ansible_user: \"admin@{{ cred }}\"}\n"},
		"an ansible_ var":             {tasks: "    - shell: \"lftp {{ ansible_mine }}@h\"\n      vars: {ansible_mine: \"{{ cred }}\"}\n    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"ansible_loop's items":        {tasks: "    - shell: \"lftp {{ ansible_loop.allitems[0] }}@h\"\n      loop: [ZZSlit]\n      loop_control: {extended: true}\n"},
		"F-A1 URL loop item":          {tasks: "    - yum: {name: \"{{ item }}\"}\n      loop: [\"https://{{ cred }}{{ at }}h/x.rpm\"]\n      vars: {at: \"@\"}\n    - file: {path: \"/srv/{{ cred }}\", state: directory}\n"},
		"F-L1 literal in loop Jinja":  {tasks: "    - shell: \"lftp {{ item }}@h\"\n      loop: \"{{ creds | default(['admin:ZZSlit']) }}\"\n"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"site.yml": head + tc.play + "  tasks:\n" + tc.tasks}
			if strings.Contains(tc.play, "role: r") {
				files["roles/r/tasks/main.yml"] = "- file: {path: /srv/r, state: directory}\n"
			}
			dir := writeRole(t, files)
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
			if err != nil {
				t.Fatal(err)
			}
			leaks(t, res, "ZZS")
		})
	}
	// A loop's items read through ansible_loop are a loop's items.
	rres, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "cred: \"admin:ZZSlit\"\n",
		"tasks/main.yml":    "- shell: \"lftp {{ ansible_loop.allitems[0] }}@h\"\n  loop: [\"admin:ZZSlit\"]\n  loop_control: {extended: true}\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	leaks(t, rres, "ZZS")
	// A plain condition, a path and a name aren't withheld: the echo
	// keeps the value.
	dir := writeRole(t, map[string]string{"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n    d: data\n  tasks:\n    - file: {path: \"/srv/{{ d }}\", state: directory}\n      when: d is defined and (d | length > 0) and ansible_facts['os_family'] in ['Debian']\n"})
	res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.HCL), `/srv/data`) && !strings.Contains(string(res.HCL), `/srv/{{ d }}`) {
		t.Errorf("a structured value under a plain condition was withheld:\n%s", res.HCL)
	}
}

// A value a structured argument reads has to keep the argument's shape
// too, through every name it reads, wherever it's bound; ordinary
// values, and the few exact forms some arguments take, still convert.
func TestStructuredValueShape(t *testing.T) {
	conv := func(vars, tasks string) Result {
		t.Helper()
		dir := writeRole(t, map[string]string{"site.yml": "- hosts: web\n  gather_facts: false\n  vars:\n" + vars + "  tasks:\n" + tasks})
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	for name, tc := range map[string]struct{ vars, tasks string }{
		"owner":           {"    cred: \"admin:ZZSpw\"\n", "    - file: {path: /srv/x, owner: \"{{ cred }}\"}\n"},
		"through a var":   {"    cred: \"admin:ZZSpw\"\n    o: \"{{ cred }}\"\n", "    - user: {name: \"{{ o }}\"}\n"},
		"set_fact":        {"    cred: \"admin:ZZSpw\"\n", "    - set_fact: {o: \"{{ cred }}\"}\n    - service: {name: \"{{ o }}\", state: started}\n"},
		"task vars":       {"", "    - file: {path: /srv/x, mode: \"{{ m }}\"}\n      vars: {m: \"a@ZZSpw\"}\n"},
		"a default()":     {"", "    - file: {path: /srv/x, group: \"{{ g | default('admin:ZZSpw') }}\"}\n"},
		"path with colon": {"    d: \"admin:ZZSpw\"\n", "    - file: {path: \"/srv/{{ d }}\", state: directory}\n"},
		"timezone colon":  {"    z: \"a:ZZSpw\"\n", "    - timezone: {name: \"{{ z }}\"}\n"},
	} {
		t.Run(name, func(t *testing.T) { leaks(t, conv(tc.vars, tc.tasks), "ZZS") })
	}
	res := conv("    o: www-data\n    m: \"u=rwx,g-w\"\n    z: America/Denver\n    u: getty@tty1\n    c: \"*/5\"\n    p: 8080/tcp\n    n: 10.0.0.0/8\n    d: srv/data\n",
		"    - file: {path: \"/{{ d }}\", owner: \"{{ o }}\", state: directory}\n    - file: {path: /srv/y, mode: \"{{ m }}\", state: directory}\n"+
			"    - timezone: {name: \"{{ z }}\"}\n    - service: {name: \"{{ u }}\", state: started}\n"+
			"    - cron: {name: backup, minute: \"{{ c }}\", job: /bin/true}\n    - firewalld: {port: \"{{ p }}\", state: enabled, permanent: true, immediate: true}\n"+
			"    - iptables: {chain: INPUT, source: \"{{ n }}\", jump: ACCEPT}\n")
	for _, v := range []string{"www-data", "America/Denver", "getty@tty1", "*/5", "8080/tcp", "10.0.0.0/8", "/srv/data"} {
		if !strings.Contains(string(res.HCL), v) {
			t.Errorf("%s was withheld:\n%s", v, res.HCL)
		}
	}
	for _, i := range res.Review {
		if strings.Contains(i.Reason, "withholds") {
			t.Errorf("an ordinary value was withheld: %+v", i)
		}
	}
}
