// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A task that goes to review is echoed into the circuit with its secret
// arguments left out: redhat_subscription's activationkey reached the
// circuit's comments before.
func TestReviewEchoHidesSecretNames(t *testing.T) {
	for _, task := range []string{
		"community.general.redhat_subscription: {state: present, activationkey: SEKRETvalue1, org_id: '1'}",
		"redhat_subscription: state=present activationkey=SEKRETvalue1 org_id=1",
		"community.general.foo: {activation_key: SEKRETvalue1}",
		"community.general.foo: {license_key: SEKRETvalue1}",
		"community.general.foo: {licensekey: SEKRETvalue1}",
		"community.general.foo: {auth_key: SEKRETvalue1}",
		"community.general.foo: {wifi_psk: SEKRETvalue1}",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - name: t\n      "+task+"\n")
		if strings.Contains(shown(res), "SEKRET") {
			t.Errorf("%s:\n%s", task, shown(res))
		}
	}
}

// secretNames2174 are argument names #2174 found leaking past the echo and
// -host-modules, hyphenated, joined up and with other key words.
var secretNames2174 = []string{
	"activation_keys", "activationkeys", "activation-key", "licence_key", "pre_shared_key", "preshared_key", "shared_key",
	"community_string", "snmp_community", "pin", "otp", "keytab", "connection_string", "dsn", "webhook_url", "secret_id", "bind_pw", "bindpw",
	"encryption_key", "master_key", "signing_key", "account_key", "storage_account_key", "consumer_key", "app_key", "tsig_key",
	"registration_key", "enrollment_key", "hmac_key", "tls_key", "ssl_key", "privatekey", "private_key_content", "key_data",
	"password_hash", "authorization", "bearer", "cookie", "jwt",
}

// Each name is hidden in the echo as a mapping key, nested, and in
// free-form key=value text.
func TestReviewEchoHidesSecretNames2174(t *testing.T) {
	for _, name := range secretNames2174 {
		for _, task := range []string{
			"community.general.foo: {" + name + ": SEKRETvalue1}",
			"community.general.foo: {outer: {" + name + ": SEKRETvalue1}}",
			"community.general.foo: state=present " + name + "=SEKRETvalue1",
		} {
			res := convertString(t, "- hosts: all\n  tasks:\n    - name: t\n      "+task+"\n")
			if strings.Contains(shown(res), "SEKRET") {
				t.Errorf("%s:\n%s", task, shown(res))
			}
		}
	}
}

// Under -host-modules, a task passing any of the names stays for review
// instead of putting the value in a script step's args.
func TestHostModulesRefusesSecretNames2174(t *testing.T) {
	for _, name := range secretNames2174 {
		for _, task := range []string{
			"community.general.foo: {" + name + ": SEKRETvalue1}",
			"community.general.foo: {outer: {" + name + ": SEKRETvalue1}}",
		} {
			res := convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      "+task+"\n")
			if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "looks like a secret") || strings.Contains(shown(res), "SEKRET") {
				t.Errorf("%s: review %+v\n%s", task, res.Review, res.HCL)
			}
		}
	}
}

// A value that looks like a secret is refused under -host-modules whatever
// its argument is called.
func TestHostModulesRefusesSecretValue(t *testing.T) {
	res := convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      community.general.foo: {url: 'https://bob:SEKRETvalue1@example.com/'}\n")
	// The gate's reason comes first now (#2220 rescan 45).
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, looksSecret) || strings.Contains(shown(res), "SEKRET") {
		t.Errorf("review %+v\n%s", res.Review, res.HCL)
	}
}

// key alone is not a secret: authorized_key's is a public key, and
// xattr's is an attribute name.
func TestBareKeyStaysVisible(t *testing.T) {
	res := convertString(t, "- hosts: all\n  tasks:\n    - name: t\n      ansible.posix.acl: {key: PUBLICvalue1, path: /a}\n")
	if !strings.Contains(shown(res), "PUBLICvalue1") {
		t.Errorf("bare key hidden:\n%s", shown(res))
	}
	res = convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      community.general.xattr: {path: /a, key: PUBLICvalue1}\n")
	if len(res.Review) != 0 || !strings.Contains(string(res.HCL), "PUBLICvalue1") {
		t.Errorf("review %+v\n%s", res.Review, res.HCL)
	}
}

// A flag naming a secret in a command line hides the value after = or a
// space, hyphenated or not; other flags stay.
func TestReviewEchoHidesSecretFlags(t *testing.T) {
	for _, cmd := range []string{
		"subscription-manager register --activation-key=SEKRETvalue1 --org=ACME",
		"subscription-manager register --activationkey SEKRETvalue1 --org ACME",
		"mysql -u root --password SEKRETvalue1 --host ACME",
		"tailscale up --auth-key=SEKRETvalue1 --hostname ACME",
		"foo --license-key SEKRETvalue1 --org=ACME",
		"foo --auth-key=SEKRETvalue2 --license-key SEKRETvalue1 --org ACME",
		"foo --password 'SEKRET value1' --org ACME",
		"foo --force bind_pw=SEKRETvalue1 --org ACME",
	} {
		for _, mod := range []string{"command", "shell"} {
			// A loop sends the task to review, so it is echoed.
			res := convertString(t, "- hosts: all\n  tasks:\n    - name: t\n      "+mod+": "+cmd+"\n      loop: \"{{ qs }}\"\n      changed_when: false\n")
			out := shown(res)
			if len(res.Review) == 0 {
				t.Fatalf("%s: not sent to review, so not echoed:\n%s", cmd, out)
			}
			// The secret is a signal, so ACME is withheld too (#2220, the
			// blunt rule).
			if strings.Contains(out, "SEKRET") {
				t.Errorf("%s:\n%s", cmd, out)
			}
		}
	}
}

// A secret a play variable holds counts once filled in.
func TestHostModulesRefusesSecretVariable(t *testing.T) {
	res := convertHostModules(t, "- hosts: box\n  vars: {repo: 'https://bob:SEKRETvalue1@example.com/'}\n  tasks:\n    - name: t\n      community.general.foo: {url: '{{ repo }}'}\n")
	// The play withholds it, so the step reads its secret mark (#2220).
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "a secret the play or inventory sets") || strings.Contains(shown(res), "SEKRET") {
		t.Errorf("review %+v\n%s", res.Review, res.HCL)
	}
}

// A secret-sounding name with a bool, or one that names a certificate or a
// key's kind, holds no secret: it stays in the echo and converts under
// -host-modules. A module named like a secret, as authorized_key is, keeps
// its arguments, each read alone.
func TestSecretNamesThatHoldNone(t *testing.T) {
	const play = `- hosts: all
  tasks:
    - name: t
      community.general.xattr: {use_psk: true, validate_certs: no, ca_cert: /etc/CAfile1, ssh_key_bits: 4096%s}
      loop: "{{ qs }}"
    - name: u
      authorized_key: {user: bob, key: PUBLICvalue1, path: /x}
      loop: "{{ qs }}"
    - name: v
      community.general.xattr: %s
`
	// None of these is a secret signal, so the echo keeps them, from a
	// module the converter knows, as one it doesn't is a signal. A free
	// form's use_psk=yes is one: its value has no tag, so it may be the
	// string "yes".
	out := shown(convertString(t, fmt.Sprintf(play, "", "x=1")))
	for _, want := range []string{"use_psk: true", "validate_certs: no", "ca_cert: /etc/CAfile1", "ssh_key_bits: 4096", "key: PUBLICvalue1"} {
		if !strings.Contains(out, want) {
			t.Errorf("echo lacks %q:\n%s", want, out)
		}
	}
	// With a secret beside them, everything is withheld (#2220, the blunt
	// rule).
	if out := shown(convertString(t, fmt.Sprintf(play, ", passphrase: SEKRETvalue1", "use_psk=yes bind_pw=SEKRETvalue2"))); strings.Contains(out, "SEKRET") {
		t.Errorf("echo shows a secret:\n%s", out)
	}
	res := convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      community.general.foo: {use_psk: true, validate_certs: no, ca_cert: /etc/ca, key_id: ABC}\n")
	if len(res.Review) != 0 {
		t.Errorf("review %+v\n%s", res.Review, res.HCL)
	}
}

// A secret-named key at a task's top level, a module named like a secret,
// whose secret has a plain name such as data, and a task in a block or an
// action are left out of the echo (#2176).
func TestReviewEchoHidesTaskLevelSecrets(t *testing.T) {
	for _, task := range []string{
		"include_tasks: x.yml\n      db_password: SEKRETv1",
		"community.general.foo: {a: 1}\n      my_password: SEKRETv1",
		"community.general.foo: {a: 1}\n      vault_token: SEKRETv1",
		"docker_secret: {name: x, data: SEKRETv1}",
		"docker_secret: name=x data=SEKRETv1",
		"community.docker.docker_secret: {name: x, data: SEKRETv1}",
		"docker_secret:\n      args: {name: x, data: SEKRETv1}",
		"action: docker_secret name=x data=SEKRETv1",
		"action: {module: docker_secret, name: x, data: SEKRETv1}",
		"podman_secret: {name: x, data: SEKRETv1}",
		"hashivault_secret: {secret: x, data: {v: SEKRETv1}}",
		"jenkins_credential: {id: x, text: SEKRETv1}",
		"win_credential: {name: x, attributes: [{name: a, data: SEKRETv1}]}",
		"consul_token: {description: SEKRETv1}",
		"github_token: [SEKRETv1]",
		"block:\n        - docker_secret: {name: x, data: SEKRETv1}",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - name: t\n      "+task+"\n      loop: \"{{ qs }}\"\n")
		if len(res.Review) == 0 || strings.Contains(shown(res), "SEKRET") {
			t.Errorf("%s:\n%s", task, shown(res))
		}
	}
}

// A play that can't be imported and a role's parameter it has no variable
// for are echoed with their secret-named keys left out.
func TestReviewEchoHidesPlayAndRoleSecrets(t *testing.T) {
	res := convertString(t, "- import_playbook: nothere.yml\n  db_password: SEKRETv1\n")
	if len(res.Review) == 0 || strings.Contains(shown(res), "SEKRET") {
		t.Errorf("import_playbook:\n%s", shown(res))
	}
	for _, entry := range []string{"{role: r1, db_password: SEKRETv1, nope: 1}", "{role: r1, token: [SEKRETv1], nope: 1}"} {
		dir := writeRole(t, map[string]string{
			"roles/r1/tasks/main.yml": "- copy: {dest: /tmp/a, content: x}\n",
			"p.yml":                   "- hosts: all\n  roles: [" + entry + "]\n",
		})
		res, err := ConvertWith(filepath.Join(dir, "p.yml"), Options{Roles: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Review) == 0 || strings.Contains(shown(res), "SEKRET") {
			t.Errorf("%s:\n%s", entry, shown(res))
		}
	}
}

// Under -host-modules, a free-form value that was quoted is a string, so
// password="yes" is a secret.
func TestHostModulesFreeFormQuotedBool(t *testing.T) {
	res := convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      community.general.foo: password=\"yes\" x=1\n")
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, looksSecret) {
		t.Errorf("review %+v\n%s", res.Review, res.HCL)
	}
}

// A secret flag's value continued on the next line, quoted with an escaped
// quote, or with a quote left open, is hidden whole.
func TestReviewEchoHidesQuotedFlagValues(t *testing.T) {
	for _, cmd := range []string{
		"\"foo --password \\\\\\nSEKRETv1 --org ACME\"",
		"'foo --password \"a\\\"b SEKRETv1\" --org ACME'",
		"'foo --org ACME --password \"a SEKRETv1'",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - name: t\n      shell: "+cmd+"\n      loop: \"{{ qs }}\"\n")
		if out := shown(res); len(res.Review) == 0 || strings.Contains(out, "SEKRET") {
			t.Errorf("%s:\n%s", cmd, out)
		}
	}
}

// A with_ loop named like a secret is hidden, as before #2176.
func TestReviewEchoHidesSecretWithLoops(t *testing.T) {
	for _, k := range []string{"with_password: SEKRETv1", "with_aws_secret: [SEKRETv1]", "with_token: [SEKRETv1]"} {
		res := convertString(t, "- hosts: box\n  tasks:\n    - name: t\n      community.general.foo: {a: 1}\n      "+k+"\n")
		if strings.Contains(shown(res), "SEKRET") {
			t.Errorf("%s:\n%s", k, shown(res))
		}
	}
	res := convertString(t, "- hosts: box\n  tasks:\n    - name: t\n      community.general.xattr: {a: 1}\n      with_items: [shown_item]\n")
	if !strings.Contains(shown(res), "shown_item") {
		t.Errorf("with_items hidden:\n%s", shown(res))
	}
}

// Under -host-modules, a module named like a secret store is refused
// whatever its arguments are called, by name and in every form, since its
// secret has a plain name such as data (#2178). The reason names the
// module, never a value.
func TestHostModulesRefusesSecretModules(t *testing.T) {
	for _, task := range []string{
		"docker_secret: {name: x, data: SEKRETv1}",
		"docker_secret: name=x data=SEKRETv1",
		"community.docker.docker_secret: {name: x, data: SEKRETv1}",
		"docker_secret:\n      args: {name: x, data: SEKRETv1}",
		"docker_secret: yes\n      args: {name: x, data: SEKRETv1}",
		"podman_secret: {name: x, data: SEKRETv1}",
		"jenkins_credential: {id: x, text: SEKRETv1}",
		"community.hashi_vault.hashivault_secret: {secret: x, data: {v: SEKRETv1}}",
		"win_credential: {name: x, secret: SEKRETv1}",
		"consul_token: {description: SEKRETv1}",
		"github_token: {note: SEKRETv1}",
	} {
		res := convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      "+task+"\n")
		mod := strings.TrimSuffix(strings.Fields(task)[0], ":")
		if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, mod) && !strings.Contains(res.Review[0].Reason, "a literal value") || strings.Contains(shown(res), "SEKRET") {
			t.Errorf("%s: review %+v\n%s", task, res.Review, res.HCL)
		}
	}
	// action: and local_action: never reach -host-modules.
	for _, task := range []string{"action: docker_secret name=x data=SEKRETv1", "local_action: {module: docker_secret, data: SEKRETv1}"} {
		res := convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      "+task+"\n")
		if len(res.Review) != 1 || strings.Contains(shown(res), "SEKRET") {
			t.Errorf("%s: review %+v\n%s", task, res.Review, res.HCL)
		}
	}
}

// A module named like a secret store with a bool for its value still takes
// its secret through args:, and the echo leaves that out.
func TestReviewEchoHidesBoolSecretModule(t *testing.T) {
	for _, task := range []string{
		"docker_secret: yes\n      args: {name: x, data: SEKRETv1}",
		"community.docker.docker_secret: true\n      args: {name: x, data: SEKRETv1}",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - name: t\n      "+task+"\n      loop: \"{{ qs }}\"\n")
		if len(res.Review) == 0 || strings.Contains(shown(res), "SEKRET") {
			t.Errorf("%s:\n%s", task, shown(res))
		}
	}
}

// A play echoed whole, such as an import_playbook that can't be read, has
// its tasks read as tasks: a secret module's action is left out, and
// authorized_key's public key stays.
func TestReviewEchoHidesPlayTasks(t *testing.T) {
	for _, k := range []string{"tasks", "pre_tasks", "post_tasks", "handlers"} {
		res := convertString(t, "- import_playbook: nothere.yml\n  "+k+":\n    - action: docker_secret name=x data=SEKRETv1\n    - authorized_key: {user: bob, key: PUBLICvalue1}\n")
		out := shown(res)
		// The import it can't read withholds every value, so the echo
		// keeps only keys (#2220 rescan 21).
		if len(res.Review) == 0 || strings.Contains(out, "SEKRET") || strings.Contains(out, "PUBLICvalue1") || !strings.Contains(out, "authorized_key") {
			t.Errorf("%s:\n%s", k, out)
		}
	}
}

// Under -host-modules, key, value, data and content are refused by their
// value when it looks like a secret, and pass when it doesn't.
func TestHostModulesPlainNamesBySecretValue(t *testing.T) {
	for _, k := range []string{"key", "value", "data", "content"} {
		res := convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      community.general.consul_kv: {"+k+": 'ghp_SEKRETv1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'}\n")
		if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, looksSecret) || strings.Contains(shown(res), "SEKRET") {
			t.Errorf("%s: review %+v\n%s", k, res.Review, res.HCL)
		}
	}
	res := convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      community.general.consul_kv: {key: app/PLAINkey, value: PLAINvalue, data: PLAINdata}\n")
	if len(res.Review) != 0 || !strings.Contains(string(res.HCL), "PLAINvalue") {
		t.Errorf("review %+v\n%s", res.Review, res.HCL)
	}
}

// More command-line forms of a secret flag hide its value (#2178).
func TestReviewEchoHidesFlagForms(t *testing.T) {
	for _, cmd := range []string{
		"\"foo --password=\\\\\\nSEKRETv1 --org ACME\"",
		"\"foo --password=\\\\\\n  SEKRETv1 --org ACME\"",
		"\"foo --password\\nSEKRETv1 --org ACME\"",
		"'foo --password a\\ SEKRETv1 --org ACME'",
		"'foo --password $(echo a SEKRETv1) --org ACME'",
		"'foo --password `echo a SEKRETv1` --org ACME'",
		"'foo --password -- SEKRETv1 --org ACME'",
		"'foo --bindpw=-SEKRETv1 --org ACME'",
		"'foo --password \"-SEKRETv1\" --org ACME'",
		"'foo ñ--password SEKRETv1 --org ACME'",
		"'foo --key SEKRETv1 --org ACME'",
		"'foo /password SEKRETv1 /org ACME'",
		"'foo /bindpw:SEKRETv1 /org ACME'",
		"'foo --password_ñ=SEKRETv1 --org ACME'",
		"'foo --contraseña_password SEKRETv1 --org ACME'",
	} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - name: t\n      shell: "+cmd+"\n      loop: \"{{ qs }}\"\n")
		if out := shown(res); len(res.Review) == 0 || strings.Contains(out, "SEKRET") {
			t.Errorf("%s:\n%s", cmd, out)
		}
	}
	// A path's last part isn't a flag, and key= stays a public key.
	for _, cmd := range []string{"'cat /etc/password VISIBLE1 --org ACME'", "'foo key=VISIBLE1 --org ACME'"} {
		res := convertString(t, "- hosts: all\n  tasks:\n    - name: t\n      shell: "+cmd+"\n      loop: \"{{ qs }}\"\n")
		if out := shown(res); !strings.Contains(out, "VISIBLE1") {
			t.Errorf("%s:\n%s", cmd, out)
		}
	}
}

// A secret-named flag with no value of its own, followed by another flag,
// leaves that flag to be read: its value is hidden (#2192).
func TestReviewEchoFlagWithoutValue(t *testing.T) {
	cmds := []string{
		"kubeadm join --discovery-token-unsafe-skip-ca-verification --token SEKRETv1 --org ACME",
		"foo --no-password --token SEKRETv1 --org ACME",
		"foo --ask-pass --token SEKRETv1 --org ACME",
		"foo --password-stdin --password SEKRETv1 x --org ACME",
		"foo --use-token --secret 'SEKRETv1' --org ACME",
		"foo --skip-password\n  --api-key SEKRETv1 --org ACME",
		"foo --ask-pass --token\tSEKRETv1 --org ACME",
		"foo --ask-pass --token \\\n SEKRETv1 --org ACME",
		"foo --password -- --token SEKRETv1 --org ACME",
		"foo --pass --pass SEKRETv1 --org ACME",
	}
	for _, cmd := range cmds {
		if out := hideSecretArgs(cmd); strings.Contains(out, "SEKRET") || !strings.Contains(out, "ACME") {
			t.Errorf("%q => %q", cmd, out)
		}
	}
	for _, mod := range []string{"shell", "command", "win_command", "raw"} {
		for _, cmd := range cmds {
			q := strconv.Quote(cmd)
			res := convertString(t, "- hosts: all\n  tasks:\n    - name: t\n      "+mod+": "+q+"\n      loop: \"{{ qs }}\"\n")
			if out := shown(res); len(res.Review) == 0 || strings.Contains(out, "SEKRET") {
				t.Errorf("%s %s:\n%s", mod, cmd, out)
			}
			res = convertString(t, "- import_playbook: nothere.yml\n  tasks:\n    - "+mod+": "+q+"\n")
			if out := shown(res); len(res.Review) == 0 || strings.Contains(out, "SEKRET") {
				t.Errorf("play %s %s:\n%s", mod, cmd, out)
			}
		}
	}
}

// hideSecretArgs takes linear time: 64 KB of names, each with a value that
// runs to the end, is read well under a second.
func TestHideSecretArgsLinear(t *testing.T) {
	if raceOn {
		// Timing means little under -race, and the runs cost minutes there.
		t.Skip("a timing test, skipped under -race")
	}
	for _, unit := range []string{"a=", "a=\"", "ñ=", "a=\\\n", "a=\\ ", "-a \\ ", "-a ", "-a $(x ", "a=$(x ", "-a `x ", "/a:", "--a\n", "-a -- ",
		"password=", "password=\"", "--password ", "--password -- ", "--pass\n", "/password:"} {
		// A ratio, not a fixed limit, so a slow runner can't fail it (#2218):
		// four times the input takes about 4x as long if linear, 16x if
		// quadratic. CI measured up to 6.6x on linear code while other
		// packages ran, so the limit is 10x. Below 64 KB fixed costs blur
		// the ratio. The two sizes alternate, so a burst of load slows
		// both, and the best of five runs keeps out a stall.
		// A measurement over the limit is taken again, up to three times
		// in all, as load can outlast five runs: quadratic code is over it
		// every time, linear code under it once the load passes.
		small, big := strings.Repeat(unit, (64<<10)/len(unit)), strings.Repeat(unit, (256<<10)/len(unit))
		var bs, bb time.Duration
		for range 3 {
			bs, bb = time.Duration(1<<63-1), time.Duration(1<<63-1)
			for range 5 {
				t0 := time.Now()
				hideSecretArgs(small)
				t1 := time.Now()
				hideSecretArgs(big)
				bs, bb = min(bs, t1.Sub(t0)), min(bb, time.Since(t1))
			}
			bs = max(bs, time.Microsecond)
			if bb <= 10*bs {
				break
			}
		}
		if bb > 10*bs {
			t.Errorf("%q: 64 KB took %v, 256 KB %v (%.1fx)", unit, bs, bb, float64(bb)/float64(bs))
		}
	}
}

// Under -host-modules, a module named like a key that holds a public key or
// makes one on the host isn't refused for its name; a passphrase is still
// refused by its own.
func TestHostModulesPublicKeyModules(t *testing.T) {
	for _, task := range []string{
		"community.general.pacman_key: {id: ABC, url: 'https://example.com/k'}",
		"community.general.java_cert: {cert_path: /x, keystore_path: /y}",
		"community.general.github_deploy_key: {owner: o, repo: r, name: n, key: 'ssh-ed25519 AAAA'}",
		"community.crypto.openssl_publickey: {path: /x.pub}",
	} {
		res := convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      "+task+"\n")
		if len(res.Review) != 0 {
			t.Errorf("%s: review %+v", task, res.Review)
		}
	}
	for _, mod := range []string{"openssl_privatekey"} {
		res := convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      "+mod+": {path: /x, passphrase: SEKRETv1}\n")
		if len(res.Review) != 1 || strings.Contains(shown(res), "SEKRET") {
			t.Errorf("%s: review %+v\n%s", mod, res.Review, res.HCL)
		}
	}
	res := convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      openssl_privatekey: {path: /x}\n")
	if len(res.Review) != 0 {
		t.Errorf("openssl_privatekey: review %+v\n%s", res.Review, res.HCL)
	}
}

// openssl_privatekey_pipe takes the current private key as content, a
// plain name, so it stays a secret module: hidden in the echo, refused
// under -host-modules, in every form.
func TestPrivateKeyPipeStaysSecret(t *testing.T) {
	const key = "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JSUV2Z0lCQURBTkJna3Fo"
	for _, task := range []string{
		"community.crypto.openssl_privatekey_pipe: {content: " + key + ", content_base64: true}",
		"openssl_privatekey_pipe: {content: " + key + "}",
		"openssl_privatekey_pipe: content=" + key,
	} {
		res := convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      "+task+"\n")
		if len(res.Review) != 1 || strings.Contains(shown(res), key) {
			t.Errorf("host-modules %s: review %+v\n%s", task, res.Review, shown(res))
		}
		res = convertString(t, "- hosts: box\n  tasks:\n    - name: t\n      "+task+"\n      loop: \"{{ qs }}\"\n")
		if strings.Contains(shown(res), key) {
			t.Errorf("echo %s:\n%s", task, shown(res))
		}
	}
	if got := hideSecretArgs("x a\u00f1--password SEKRETv1"); strings.Contains(got, "SEKRET") {
		t.Errorf("a\u00f1--password: %q", got)
	}
}

// Names as main read them: a trailing dash belongs to the name, and a
// non-ASCII letter never carries a name across a dash.
func TestArgNameEdges(t *testing.T) {
	for _, in := range []string{
		"password-=SEKRETv1", "password--=SEKRETv1", "token-=SEKRETv1", "api-key-=SEKRETv1", "key-=SEKRETv1",
		"--password- SEKRETv1", "--password-- SEKRETv1", "--token- SEKRETv1", "--key- SEKRETv1", "-password-file- SEKRETv1",
		"x a\u00f1-password SEKRETv1", "x a\u00f1--password SEKRETv1", "--password_\u00f1=SEKRETv1",
		"--contrase\u00f1a_password SEKRETv1", "--password-stdin --token SEKRETv1",
		"x a\u00f1_password-=SEKRETv1",
	} {
		if got := hideSecretArgs(in); strings.Contains(got, "SEKRET") {
			t.Errorf("%q: %q", in, got)
		}
	}
	// A whole-word secret glued on after a non-ASCII letter is read as
	// main read it, from the ASCII text after that letter.
	for _, w := range []string{"auth", "bearer", "cookie", "session", "hash", "cert", "otp", "dsn", "jwt"} {
		for _, pre := range []string{"a\u00f1", "a\u65e5", "a-\u00f1", "a_\u00f1"} {
			in := "x " + pre + w + "=SEKRETv1"
			if got := hideSecretArgs(in); strings.Contains(got, "SEKRET") {
				t.Errorf("%q: %q", in, got)
			}
		}
	}
	if got := hideSecretArgs("--org ACME --password-stdin"); !strings.Contains(got, "ACME") {
		t.Errorf("--org hidden: %q", got)
	}
}

// mainHideSecretArgs is hideSecretArgs as #2176 shipped it, kept here as
// the oracle: the echo must hide at least what it hid.
func mainHideSecretArgs(s string) string {
	name := regexp.MustCompile(`-{0,2}[A-Za-z][\w-]*`)
	value := regexp.MustCompile(`^(?:[^\s"']|"(?:[^"\\]|\\.)*"|'[^']*')*`)
	space := regexp.MustCompile(`^(?:[ \t]|\\\r?\n)+`)
	var b strings.Builder
	last := 0
	for _, m := range name.FindAllStringIndex(s, -1) {
		if m[0] < last {
			continue
		}
		n, rest := s[m[0]:m[1]], s[m[1]:]
		var v int
		switch {
		case strings.HasPrefix(rest, "="):
			v = 1
		case n[0] == '-' && space.MatchString(rest):
			v = len(space.FindString(rest))
			if strings.HasPrefix(rest[v:], "-") {
				continue
			}
		default:
			continue
		}
		start := m[1] + v
		val := value.FindString(s[start:])
		if r := s[start+len(val):]; strings.HasPrefix(r, `"`) || strings.HasPrefix(r, "'") {
			val += strings.SplitN(r, "\n", 2)[0]
		}
		if !secretArgName(strings.TrimLeft(n, "-")) || yaml11Bool.MatchString(val) {
			continue
		}
		b.WriteString(s[last:start] + secretLeftOut)
		last = start + len(val)
	}
	return b.String() + s[last:]
}

// The echo never shows a value the #2176 reading hid, over random command
// lines built from the pieces that broke it before.
func TestHideSecretArgsCoversMain(t *testing.T) {
	toks := []string{"a", "\u00f1", "\u65e5", "\u0301", "\u0663", "-", "-", "--", "_", "9", "/", ":", "=", " ", " ", "\n", "\\\n", "\\ ",
		"\"", "'", "$(", ")", "x=", "auth", "password", "token", "key", "otp", "pin", "yes", "x", "SEKRETa", "SEKRETa"}
	r := rand.New(rand.NewSource(7))
	for i := 0; i < 300000; i++ {
		var sb strings.Builder
		for j, k := 0, 3+r.Intn(9); j < k; j++ {
			sb.WriteString(toks[r.Intn(len(toks))])
		}
		in := sb.String()
		if strings.Count(hideSecretArgs(in), "SEKRETa") > strings.Count(mainHideSecretArgs(in), "SEKRETa") {
			t.Fatalf("%q: shows a value #2176 hid\n got %q\nmain %q", in, hideSecretArgs(in), mainHideSecretArgs(in))
		}
	}
	for _, in := range []string{
		"docker login --password-stdin\nOPTS=--password SEKRETv1",
		"foo --ask-pass\nEXTRA=--token SEKRETv1 ./run",
		"foo --ask-pass\n  x=--token SEKRETv1", "--password=\\\n--token SEKRETv1", "--password a\\ --token SEKRETv1",
		"/password:--token SEKRETv1", "--key=--token SEKRETv1",
		"a\u00f1_-password SEKRETv1", "a\u00f19--token SEKRETv1", "a\u00f19-auth SEKRETv1", "a\u00f1__--auth SEKRETv1",
	} {
		if got := hideSecretArgs(in); strings.Contains(got, "SEKRET") {
			t.Errorf("%q: %q", in, got)
		}
	}
}
