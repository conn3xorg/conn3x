package ansible

import (
	"strings"
	"testing"
)

// A reason built from a looped argument shows the item as ${item.value},
// not the converter's NUL marks, which made grep read the file as binary.
func TestReasonHidesMarks(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"tasks/main.yml": `- name: copy configs
  template:
    src: "{{ item }}.j2"
    dest: "/etc/apt/apt.conf.d/{{ item }}"
  loop: [20auto-upgrades, 50unattended-upgrades]
`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.Files["main.circuit.hcl"])
	if strings.Contains(hcl, "\x00") {
		t.Errorf("NUL in output:\n%q", hcl)
	}
	for _, r := range res.Review {
		if strings.Contains(r.Reason, "\x00") {
			t.Errorf("NUL in reason %q", r.Reason)
		}
	}
	if !strings.Contains(hcl, "${item.value}.j2 was not found") {
		t.Errorf("want ${item.value}.j2 in reason:\n%s", hcl)
	}
}

// A reason a module returns, not only one through fail, shows the reference for
// a role default it quotes: nodejs's RPM from a URL with its version in.
func TestReasonHidesMarksReturned(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "nodejs_version: \"16.x\"\n",
		"tasks/main.yml": `- name: add repo
  dnf:
    name: "https://rpm.example.com/pub_{{ nodejs_version }}/release.noarch.rpm"
    state: present
`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.Files["main.circuit.hcl"])
	if strings.Contains(hcl, "\x00") {
		t.Errorf("NUL in output:\n%q", hcl)
	}
	for _, r := range res.Review {
		if strings.Contains(r.Reason, "\x00") {
			t.Errorf("NUL in reason %q", r.Reason)
		}
	}
	if !strings.Contains(hcl, "pub_${var.nodejs_version}/release") {
		t.Errorf("want pub_${var.nodejs_version}/release in reason:\n%s", hcl)
	}
}
