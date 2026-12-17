// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"strings"
	"testing"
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
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "looks like a secret") || strings.Contains(shown(res), "SEKRET") {
		t.Errorf("review %+v\n%s", res.Review, res.HCL)
	}
}

// key alone is not a secret: authorized_key's is a public key, and
// xattr's is an attribute name.
func TestBareKeyStaysVisible(t *testing.T) {
	res := convertString(t, "- hosts: all\n  tasks:\n    - name: t\n      community.general.foo: {key: PUBLICvalue1, path: /a}\n")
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
			res := convertString(t, "- hosts: all\n  tasks:\n    - name: t\n      "+mod+": "+cmd+"\n      loop: \"{{ q }}\"\n      changed_when: false\n")
			out := shown(res)
			if len(res.Review) == 0 {
				t.Fatalf("%s: not sent to review, so not echoed:\n%s", cmd, out)
			}
			if strings.Contains(out, "SEKRET") || !strings.Contains(out, "ACME") {
				t.Errorf("%s:\n%s", cmd, out)
			}
		}
	}
}

// A secret a play variable holds counts once filled in.
func TestHostModulesRefusesSecretVariable(t *testing.T) {
	res := convertHostModules(t, "- hosts: box\n  vars: {repo: 'https://bob:SEKRETvalue1@example.com/'}\n  tasks:\n    - name: t\n      community.general.foo: {url: '{{ repo }}'}\n")
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "looks like a secret") || strings.Contains(shown(res), "SEKRET") {
		t.Errorf("review %+v\n%s", res.Review, res.HCL)
	}
}

// A secret-sounding name with a bool, or one that names a certificate or a
// key's kind, holds no secret: it stays in the echo and converts under
// -host-modules. A module named like a secret, as authorized_key is, keeps
// its arguments, each read alone.
func TestSecretNamesThatHoldNone(t *testing.T) {
	res := convertString(t, `- hosts: all
  tasks:
    - name: t
      community.general.foo: {use_psk: true, validate_certs: no, ca_cert: /etc/CAfile1, ssh_key_bits: 4096, passphrase: SEKRETvalue1}
      loop: "{{ q }}"
    - name: u
      authorized_key: {user: bob, key: PUBLICvalue1, path: /x}
      loop: "{{ q }}"
    - name: v
      community.general.foo: use_psk=yes bind_pw=SEKRETvalue2
`)
	out := shown(res)
	for _, want := range []string{"use_psk: true", "validate_certs: no", "ca_cert: /etc/CAfile1", "ssh_key_bits: 4096", "key: PUBLICvalue1", "use_psk=yes"} {
		if !strings.Contains(out, want) {
			t.Errorf("echo lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "SEKRET") {
		t.Errorf("echo shows a secret:\n%s", out)
	}
	res = convertHostModules(t, "- hosts: box\n  tasks:\n    - name: t\n      community.general.foo: {use_psk: true, validate_certs: no, ca_cert: /etc/ca, key_id: ABC}\n")
	if len(res.Review) != 0 {
		t.Errorf("review %+v\n%s", res.Review, res.HCL)
	}
}
