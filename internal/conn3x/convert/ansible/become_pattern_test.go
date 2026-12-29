// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A play whose hosts: is a pattern reads a become password's key in the
// vars of every host the pattern selects, and of their groups, as conn3x
// run resolves it. The value is never written (#2431).
func TestConvertBecomePattern(t *testing.T) {
	const secret = "ZZSbecome2431"
	const cipher = "6231343138343633"
	inv := "[web]\nh1 ansible_host=192.0.2.1\nh2 ansible_host=192.0.2.2\n[db]\nd1 ansible_host=192.0.2.3\n[prod]\nh2\nd1\n"
	vault := "ansible_become_password: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  " + cipher + "\n"
	key := "ansible_become_password: " + secret + "\n"
	play := func(hosts, method string) string {
		s := "- hosts: '" + hosts + "'\n  become: true\n"
		if method != "" {
			s += "  become_method: " + method + "\n"
		}
		return s + "  tasks:\n    - lineinfile: {path: /tmp/t, line: x, create: true}\n"
	}
	hostsAttr := regexp.MustCompile(`(?m)^\s*hosts\s*=\s*var\.\w+_hosts$`)
	passAttr := regexp.MustCompile(`(?m)^\s*become_password_file\s*=\s*var\.become_password_file$`)
	sudoTODO := "becomes with sudo and a become password from ansible_become_password"
	for name, tc := range map[string]struct {
		hosts, method, file, vars string
		passFile                  bool
		reason                    string // in the review, or "" for none about become
	}{
		"union":                     {hosts: "h1:h2", file: "group_vars/web.yml", vars: key, passFile: true, reason: sudoTODO},
		"comma":                     {hosts: "h1,", file: "host_vars/h1.yml", vars: key, passFile: true, reason: sudoTODO},
		"glob":                      {hosts: "h*", file: "group_vars/web.yml", vars: key, passFile: true, reason: sudoTODO},
		"intersection":              {hosts: "web:&prod", file: "host_vars/h2.yml", vars: key, passFile: true, reason: sudoTODO},
		"intersection, excluded":    {hosts: "web:&prod", file: "host_vars/h1.yml", vars: key},
		"exclusion":                 {hosts: "!h1", file: "group_vars/db.yml", vars: key, passFile: true, reason: sudoTODO},
		"exclusion, excluded":       {hosts: "!h1", file: "host_vars/h1.yml", vars: key},
		"subscript":                 {hosts: "web[0]", file: "host_vars/h1.yml", vars: key, passFile: true, reason: sudoTODO},
		"subscript, other host":     {hosts: "web[1]", file: "host_vars/h1.yml", vars: key},
		"all subscript":             {hosts: "all[0]", file: "host_vars/h1.yml", vars: key, passFile: true, reason: sudoTODO},
		"all subscript, other host": {hosts: "all[1]", file: "host_vars/h1.yml", vars: key},
		"other group":               {hosts: "h1:h2", file: "group_vars/db.yml", vars: key},
		"other key":                 {hosts: "h1:h2", file: "group_vars/web.yml", vars: "db_password: " + secret + "\n"},
		"no host matches":           {hosts: "x*", file: "group_vars/web.yml", vars: key},
		"vault":                     {hosts: "h1:h2", file: "group_vars/web.yml", vars: vault, passFile: true, reason: sudoTODO},
		"doas":                      {hosts: "h1:h2", method: "doas", file: "group_vars/web.yml", vars: "ansible_doas_pass: " + secret + "\n", reason: "add a permit nopass rule"},
		"doas, no password":         {hosts: "h1:h2", method: "doas", file: "group_vars/db.yml", vars: "ansible_doas_pass: " + secret + "\n"},
		"vault whole":               {hosts: "h1:h2", file: "group_vars/web.yml", vars: "$ANSIBLE_VAULT;1.1;AES256\n" + cipher + "\n", passFile: true, reason: "a Vault-encrypted group_vars or host_vars file may set a become password"},
		"vault whole, other":        {hosts: "h1:h2", file: "group_vars/db.yml", vars: "$ANSIBLE_VAULT;1.1;AES256\n" + cipher + "\n"},
		// A pattern that selects no host, or one Jinja may widen, is still no group.
		"doas, no host matches": {hosts: "x*", method: "doas", file: "group_vars/web.yml", vars: "ansible_doas_pass: " + secret + "\n", reason: "aren't an inventory group"},
		"doas, Jinja":           {hosts: "web:{{ more }}", method: "doas", file: "group_vars/web.yml", vars: "ansible_doas_pass: " + secret + "\n", reason: "aren't an inventory group"},
		"doas, method set":      {hosts: "h1:h2", method: "doas", file: "host_vars/h2.yml", vars: "ansible_become_method: sudo\n", reason: "the inventory sets ansible_become_method"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, map[string]string{"site.yml": play(tc.hosts, tc.method), "hosts.ini": inv, tc.file: tc.vars})
			i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
			if err != nil {
				t.Fatal(err)
			}
			res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Inventory: i})
			if err != nil {
				t.Fatal(err)
			}
			hcl, r := string(res.HCL), reasons(res)
			leaks(t, res, secret)
			leaks(t, res, cipher)
			if got := passAttr.MatchString(hcl); got != tc.passFile {
				t.Errorf("become_password_file: %v, want %v\n%s", got, tc.passFile, hcl)
			}
			if got := strings.Contains(hcl, `variable "become_password_file"`); got != tc.passFile {
				t.Errorf("variable become_password_file: %v, want %v\n%s", got, tc.passFile, hcl)
			}
			switch {
			case tc.reason == "" && (strings.Contains(r, "become password") || strings.Contains(r, "become_method")):
				t.Errorf("review %q, want none for become", r)
			case !strings.Contains(r, tc.reason):
				t.Errorf("review %q, want %q", r, tc.reason)
			}
			// hosts = and its TODO stay as for any hosts: that isn't a group.
			if !hostsAttr.MatchString(hcl) {
				t.Errorf("want hosts = var.…_hosts in\n%s", hcl)
			}
			if !strings.Contains(r, "which the inventory doesn't define as a group") {
				t.Errorf("review %q, want the hosts TODO kept", r)
			}
			if doas := strings.Contains(hcl, `become_method    = "doas"`); doas != (tc.method == "doas" && !strings.Contains(r, "become_method")) {
				t.Errorf("doas written: %v\n%s", doas, hcl)
			}
		})
	}
}

// A hosts: list reads as its items joined with ":", the pattern Ansible
// splits it into, so its output is the string pattern's; a list Ansible
// would split some other way, or that holds Jinja or a non-string, stays
// no hosts at all (#2433), whose become password may be any host's (#2438).
func TestConvertHostsList(t *testing.T) {
	const secret, cipher = "ZZSlist2433", "6231343138343634"
	inv := "[web]\nh1 ansible_host=192.0.2.1\nh2 ansible_host=192.0.2.2\n[db]\nd1 ansible_host=192.0.2.3\n"
	play := func(hosts, method string) string {
		// Anchors for the alias cases.
		s := "- vars: {x: &l [h1, d1], y: &a d1}\n  hosts: " + hosts + "\n  become: true\n"
		if method != "" {
			s += "  become_method: " + method + "\n"
		}
		return s + "  tasks:\n    - lineinfile: {path: /tmp/t, line: x, create: true}\n"
	}
	convert := func(t *testing.T, hosts, method, file, vars string) (string, string) {
		dir := writeRole(t, map[string]string{"site.yml": play(hosts, method), "hosts.ini": inv, file: vars})
		i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
		if err != nil {
			t.Fatal(err)
		}
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Inventory: i})
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, secret)
		leaks(t, res, cipher)
		return string(res.HCL), reasons(res)
	}
	key := "ansible_become_password: " + secret + "\n"
	for name, tc := range map[string]struct {
		hosts, as, method, file, vars string
		passFile                      bool
		reason                        string
	}{
		"flow":               {hosts: "[h1, d1]", as: "h1:d1", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets "h1:d1"`},
		"block":              {hosts: "\n    - h1\n    - d1", as: "h1:d1", file: "group_vars/db.yml", vars: key, passFile: true, reason: `targets "h1:d1"`},
		"vault":              {hosts: "[h1, d1]", as: "h1:d1", file: "host_vars/d1.yml", vars: "ansible_become_password: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  " + cipher + "\n", passFile: true, reason: "becomes with sudo"},
		"unselected":         {hosts: "[h1, d1]", as: "h1:d1", file: "host_vars/h2.yml", vars: key, reason: `targets "h1:d1"`},
		"one item":           {hosts: "[h1]", as: "h1", file: "host_vars/h1.yml", vars: key, passFile: true, reason: "becomes with sudo"},
		"pattern items":      {hosts: "['web:&db', '!h2']", as: "web:&db:!h2", file: "host_vars/h1.yml", vars: key, reason: `targets "web:&db:!h2"`},
		"digit name":         {hosts: "[h1, '42']", as: "h1:42", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets "h1:42"`},
		"doas":               {hosts: "[h1, d1]", as: "h1:d1", method: "doas", file: "host_vars/d1.yml", vars: "ansible_doas_pass: " + secret + "\n", reason: "add a permit nopass rule"},
		"empty":              {hosts: "[]", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets ""`},
		"empty item":         {hosts: "[h1, '']", as: "h1:", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets "h1:"`},
		"number":             {hosts: "[h1, 1]", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets ""`},
		"Jinja":              {hosts: "[h1, '{{more}}']", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets ""`},
		"host and port":      {hosts: "[h1, 'd1:22']", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets ""`},
		"IPv6":               {hosts: "[h1, 'fe80::a']", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets ""`},
		"IPv6 uncompressed":  {hosts: "[h1, '1:2:3:4:5:6:7:a']", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets ""`},
		"IPv4 in IPv6":       {hosts: "[h1, '0:0:0:0:0:0:1.2.3.4']", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets ""`},
		"comma and space":    {hosts: "[h1, 'd1, h2']", as: "h1:d1, h2", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets "h1:d1, h2"`},
		"outer space":        {hosts: "[h1, ' d1 ']", as: "h1: d1 ", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets "h1: d1 "`},
		"inner space":        {hosts: "[h1, 'd1 h2']", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets ""`},
		"alias item":         {hosts: "[h1, *a]", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets ""`},
		"whole-list alias":   {hosts: "*l", as: "h1:d1", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets "h1:d1"`},
		"commas and a colon": {hosts: "[h1, 'd1,h2:x']", file: "host_vars/h1.yml", vars: key, passFile: true, reason: `targets ""`},
	} {
		t.Run(name, func(t *testing.T) {
			hcl, r := convert(t, tc.hosts, tc.method, tc.file, tc.vars)
			if got := strings.Contains(hcl, "become_password_file = var.become_password_file"); got != tc.passFile {
				t.Errorf("become_password_file: %v, want %v\n%s", got, tc.passFile, hcl)
			}
			if !strings.Contains(r, tc.reason) {
				t.Errorf("review %q, want %q", r, tc.reason)
			}
			if tc.as == "" {
				if !strings.Contains(hcl, "hosts = var.unnamed_hosts") {
					t.Errorf("want the old hosts = var.unnamed_hosts in\n%s", hcl)
				}
				return
			}
			// The list's output is the string pattern's, byte for byte.
			wantHCL, wantR := convert(t, "'"+tc.as+"'", tc.method, tc.file, tc.vars)
			if hcl != wantHCL || r != wantR {
				t.Errorf("list %s gave\n%s\n%s\nwant, as %q,\n%s\n%s", tc.hosts, hcl, r, tc.as, wantHCL, wantR)
			}
		})
	}
}

// A play whose hosts: can't be resolved, hidden, Jinja or an unread list,
// may run on any of the inventory's hosts, so a become password's key
// anywhere in the inventory, beside the playbook or apart, gets sudo the
// file and a TODO that says may; doas stays refused. No value is read
// or written (#2438).
func TestConvertBecomeUnresolved(t *testing.T) {
	const secret = "ZZSunresolved2438"
	const cipher = "6231343138343638"
	inv := "[web]\nh1 ansible_host=192.0.2.1\n[db]\nd1 ansible_host=192.0.2.3\n[empty]\n"
	key := "ansible_become_password: " + secret + "\n"
	may := "may set a become password"
	applies := "may apply to this play's hosts, which the converter can't tell; if it does"
	for shape, hosts := range map[string]string{
		"hidden": "ghp_Zq8xK2mN4pR7tV1wY3bC6dF9gH0jL5sA2eU8",
		"Jinja":  "'h1:{{ more }}'",
		"list":   "[h1, 'd1:22']",
	} {
		for _, apart := range []bool{false, true} {
			for name, tc := range map[string]struct {
				method, file, vars, ini string
				passFile                bool
				reason                  string // in the review, or "" for none about become
			}{
				"group_vars":          {file: "group_vars/db.yml", vars: key, passFile: true, reason: "the inventory's ansible_become_password " + applies},
				"host_vars":           {file: "host_vars/d1.yml", vars: "ansible_sudo_pass: " + secret + "\n", passFile: true, reason: "the inventory's ansible_sudo_pass " + applies},
				"empty group":         {file: "group_vars/empty.yml", vars: key, passFile: true, reason: applies},
				"inline vault":        {file: "group_vars/web.yml", vars: "ansible_become_pass: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  " + cipher + "\n", passFile: true, reason: "the inventory's ansible_become_pass " + applies},
				"JSON vault":          {file: "group_vars/web.json", vars: `{"ansible_become_password": {"__ansible_vault": "$ANSIBLE_VAULT;1.1;AES256\n` + cipher + `"}}`, passFile: true, reason: "the inventory's ansible_become_password " + applies},
				"vault whole":         {file: "host_vars/d1.yml", vars: "$ANSIBLE_VAULT;1.1;AES256\n" + cipher + "\n", passFile: true, reason: "a Vault-encrypted group_vars or host_vars file " + may},
				"inventory file":      {ini: "[db:vars]\nansible_become_password=" + secret + "\n", passFile: true, reason: applies},
				"other key":           {file: "group_vars/db.yml", vars: "db_password: " + secret + "\n"},
				"doas":                {method: "doas", file: "group_vars/db.yml", vars: "ansible_doas_pass: " + secret + "\n", reason: "aren't an inventory group"},
				"doas, sudo password": {method: "doas", file: "group_vars/db.yml", vars: key, reason: "aren't an inventory group"},
			} {
				t.Run(fmt.Sprintf("%s/apart=%v/%s", shape, apart, name), func(t *testing.T) {
					s := "- hosts: " + hosts + "\n  become: true\n"
					if tc.method != "" {
						s += "  become_method: " + tc.method + "\n"
					}
					s += "  tasks:\n    - lineinfile: {path: /tmp/t, line: x, create: true}\n"
					invDir := ""
					if apart {
						invDir = "inventory/"
					}
					files := map[string]string{"site.yml": s, invDir + "hosts.ini": inv + tc.ini}
					if tc.file != "" {
						files[invDir+tc.file] = tc.vars
					}
					dir := writeRole(t, files)
					i, err := ReadInventory(filepath.Join(dir, invDir+"hosts.ini"))
					if err != nil {
						t.Fatal(err)
					}
					res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Inventory: i})
					if err != nil {
						t.Fatal(err)
					}
					hcl, r := string(res.HCL), reasons(res)
					leaks(t, res, secret)
					leaks(t, res, cipher)
					if got := strings.Contains(hcl, "become_password_file = var.become_password_file"); got != tc.passFile {
						t.Errorf("become_password_file: %v, want %v\n%s", got, tc.passFile, hcl)
					}
					switch {
					case tc.reason == "" && (strings.Contains(r, "become password") || strings.Contains(r, "become_method")):
						t.Errorf("review %q, want none for become", r)
					case !strings.Contains(r, tc.reason):
						t.Errorf("review %q, want %q", r, tc.reason)
					}
					if strings.Contains(hcl, `"doas"`) {
						t.Errorf("doas written\n%s", hcl)
					}
				})
			}
		}
	}
	// A pattern that resolves keeps reading only its own hosts' vars.
	for _, hosts := range []string{"web", "h1:h1", "x*"} {
		dir := writeRole(t, map[string]string{
			"site.yml":          "- hosts: '" + hosts + "'\n  become: true\n  tasks:\n    - lineinfile: {path: /tmp/t, line: x, create: true}\n",
			"hosts.ini":         inv,
			"group_vars/db.yml": key,
		})
		i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
		if err != nil {
			t.Fatal(err)
		}
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Inventory: i})
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, secret)
		if hcl, r := string(res.HCL), reasons(res); strings.Contains(hcl, "become_password_file") || strings.Contains(r, "become password") {
			t.Errorf("%s: a db password read for it:\n%s\n%s", hosts, hcl, r)
		}
	}
}

// A hosts: pattern with whitespace inside a term, by Python's \s, is one
// Ansible splits there, or keeps whole after a comma, so the converter
// can't tell its hosts: in a string or a list item, a become password's
// key anywhere in the inventory may apply, and doas stays refused. A
// pattern without such whitespace resolves as before (#2435).
func TestConvertHostsSpaced(t *testing.T) {
	const secret = "ZZSspaced2435"
	may := "may apply to this play's hosts, which the converter can't tell"
	convert := func(t *testing.T, hosts, method, p1, h2 string) (string, string) {
		inv := "[web]\nh1 ansible_host=192.0.2.1\nh2 ansible_host=192.0.2.2 " + h2 + "\n[db]\nd1 ansible_host=192.0.2.3\np1 ansible_host=192.0.2.4 " + p1 + "\n"
		s := "- hosts: " + hosts + "\n  become: true\n"
		if method != "" {
			s += "  become_method: " + method + "\n"
		}
		dir := writeRole(t, map[string]string{"site.yml": s + "  tasks:\n    - lineinfile: {path: /tmp/t, line: x, create: true}\n", "hosts.ini": inv})
		i, err := ReadInventory(filepath.Join(dir, "hosts.ini"))
		if err != nil {
			t.Fatal(err)
		}
		res, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{Inventory: i})
		if err != nil {
			t.Fatal(err)
		}
		leaks(t, res, secret)
		return string(res.HCL), reasons(res)
	}
	key := "ansible_become_password=" + secret
	pass := "become_password_file = var.become_password_file"
	// YAML escapes for Python's \s, but U+2000 and U+2001, which aren't
	// NFC, so the converter refuses them. U+001C to U+001F at a term's end
	// are inside it to hostpattern, as Go's TrimSpace keeps them.
	for _, ws := range []string{" ", `\t`, `\n`, `\v`, `\f`, `\r`, `\x1c`, `\x1d`, `\x1e`, `\x1f`, `\N`, `\_`, `\u1680`, `\u2002`, `\u2007`, `\u200a`, `\L`, `\P`, `\u202f`, `\u205f`, `\u3000`} {
		for form, hosts := range map[string]string{
			"string":      `"h1:d1` + ws + `p1"`,
			"list":        `[h1, "d1` + ws + `p1"]`,
			"after comma": `"h1,d1` + ws + `p1"`,
			"term's end":  `"h1,p1` + ws + `"`,
		} {
			if !strings.HasPrefix(ws, `\x1`) && form == "term's end" {
				continue // Go and Python both strip the rest
			}
			t.Run(form+" "+ws, func(t *testing.T) {
				// Ansible selects p1 in some forms and h2 in none.
				for who, vars := range map[string][2]string{"p1": {key, ""}, "h2": {"", key}} {
					hcl, r := convert(t, hosts, "", vars[0], vars[1])
					if !strings.Contains(hcl, pass) || !strings.Contains(r, may) {
						t.Errorf("key on %s: review %q, want %q and the file in\n%s", who, r, may, hcl)
					}
					if !regexp.MustCompile(`(?m)^\s*hosts\s*=\s*var\.\w+_hosts$`).MatchString(hcl) {
						t.Errorf("want hosts = var.…_hosts in\n%s", hcl)
					}
					// A list item reads as an unread list, as a space did.
					if form == "list" && !strings.Contains(hcl, "hosts = var.unnamed_hosts") {
						t.Errorf("want hosts = var.unnamed_hosts in\n%s", hcl)
					}
				}
				hcl, r := convert(t, hosts, "doas", "ansible_become_method=sudo", "")
				if strings.Contains(hcl, `"doas"`) || !strings.Contains(r, "aren't an inventory group") {
					t.Errorf("doas kept: review %q\n%s", r, hcl)
				}
			})
		}
	}
	// Without whitespace inside, the pattern resolves: a key on a host it
	// leaves out isn't read, and one on a host it selects is, without may.
	for _, hosts := range []string{`"h1:d1"`, `"h1, d1 "`, `[h1, " d1"]`} {
		if hcl, r := convert(t, hosts, "", "", key); strings.Contains(hcl, pass) || strings.Contains(r, "become password") {
			t.Errorf("%s, key on h2: review %q\n%s", hosts, r, hcl)
		}
		if hcl, r := convert(t, hosts, "", key, ""); strings.Contains(hcl, pass) || strings.Contains(r, may) {
			t.Errorf("%s, key on p1: review %q\n%s", hosts, r, hcl)
		}
	}
	if hcl, r := convert(t, `"h1:p1"`, "", key, ""); !strings.Contains(hcl, pass) || strings.Contains(r, may) {
		t.Errorf("h1:p1, key on p1: review %q\n%s", r, hcl)
	}
}
