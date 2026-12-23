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
	// A template's src is free text, so its loop's items are withheld
	// first (#2220, the structural rule).
	if !strings.Contains(hcl, "loops over items it reads") {
		t.Errorf("want the loop's reason:\n%s", hcl)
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

// Reasons a module quotes with %q, as lvol's checks do, would show a mark as
// the text \x00item.value\x00; a marked name is left for apply to check.
func TestReasonHidesQuotedMarks(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"tasks/main.yml": `- name: volumes
  lvol:
    vg: data
    lv: "{{ item }}"
    size: 10g
  loop: [app, logs]
`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	hcl := string(res.Files["main.circuit.hcl"])
	if strings.Contains(hcl, `\x00`) || strings.Contains(hcl, "\x00") {
		t.Errorf("mark in output:\n%s", hcl)
	}
	if len(res.Review) != 0 {
		t.Errorf("want no review, got %+v", res.Review)
	}
	if !strings.Contains(hcl, "lvm_logical_volume {") {
		t.Errorf("want an lvm_logical_volume step:\n%s", hcl)
	}
}

// no_log still hides a reason that quotes a marked value: readableReason runs
// first, and a ${...} can never make the reason start "sets no_log".
func TestReasonMarksUnderNoLog(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "nodejs_version: \"16.x\"\n",
		"tasks/main.yml": `- name: add repo
  dnf:
    name: "https://rpm.example.com/pub_{{ nodejs_version }}/release.noarch.rpm"
    state: present
  no_log: true
`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || res.Review[0].Reason != noLogReason {
		t.Fatalf("want only noLogReason, got %+v", res.Review)
	}
	if hcl := string(res.Files["main.circuit.hcl"]); strings.Contains(hcl, "nodejs_version") {
		t.Errorf("no_log task's reference reached the output:\n%s", hcl)
	}
}

func TestReadableReason(t *testing.T) {
	for in, want := range map[string]string{
		"":                    "",
		"plain":               "plain",
		"pub_\x00var.v\x00/x": "pub_${var.v}/x",
		"\x00\x00":            "${}",
		"\x00item.value\x00.j2 and \x00var.x\x00": "${item.value}.j2 and ${var.x}",
		"\x00omit":               "omit",
		"\x00omit \x00var.x\x00": "${omit }var.x", // callers swap omitted for omit first
	} {
		if got := readableReason(in); got != want {
			t.Errorf("readableReason(%q) = %q, want %q", in, got, want)
		}
	}
}

// lvol and lvg check the text around a variable, and a reason that quotes a
// variable shows it as ${...}, never \x00.
func TestLVMQuotedMarks(t *testing.T) {
	for name, tc := range map[string]struct {
		task, want string
		review     bool
	}{
		"lvol size variable": {"lvol: { vg: data, lv: app, size: \"{{ item }}\" }", "lvm_logical_volume {", false},
		"lvol size unit":     {"lvol: { vg: data, lv: app, size: \"{{ item }}g\" }", "lvm_logical_volume {", false},
		"lvol bad size text": {"lvol: { vg: data, lv: app, size: \"{{ item }}q\" }", `size "${item.value}q" must be a size`, true},
		// A name with more than one value's shape is free text, so its
		// loop's items are withheld first (#2220).
		"lvol bad name text": {"lvol: { vg: data, lv: \"{{ item }}/x\", size: 1g }", `loops over items it reads`, true},
		"lvg name variable":  {"lvg: { vg: \"{{ item }}\", pvs: [/dev/sdb] }", "lvm_volume_group {", false},
		"lvg bad name text":  {"lvg: { vg: \"{{ item }} x\", pvs: [/dev/sdb] }", `loops over items it reads`, true},
		// A bad literal argument beside a marked one is the one named.
		// A literal equal to another argument's fill keeps its own text (#2056).
		"lvol literal size like vg fill":   {"lvol: { vg: \"{{ item }}\", lv: app, size: conn3xvg }", `size "conn3xvg" must be a size`, true},
		"lvol literal name like size fill": {"lvol: { vg: data, lv: \"1%\", size: \"{{ item }}%\" }", `name "1%" must be an LVM name`, true},
		"lvol bad size, marked name":       {"lvol: { vg: data, lv: \"{{ item }}\", size: 100%PVS }", `size "100%PVS" must be a size`, true},
		"lvg bad pvs, marked name":         {"lvg: { vg: \"{{ item }}\", pvs: [sdb] }", `pvs "sdb"`, true},
	} {
		loop := "[a1, b2]"
		if strings.HasPrefix(name, "lvol size") {
			loop = "[10, 20]"
		}
		t.Run(name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{
				"tasks/main.yml": "- name: lvm\n  " + tc.task + "\n  loop: " + loop + "\n",
			}))
			if err != nil {
				t.Fatal(err)
			}
			hcl := string(res.Files["main.circuit.hcl"])
			if strings.Contains(hcl, `\x00`) || strings.Contains(hcl, `\u0000`) || strings.Contains(hcl, "\x00") {
				t.Errorf("mark in output:\n%s", hcl)
			}
			if got := len(res.Review) > 0; got != tc.review {
				t.Errorf("review = %v, want %v: %+v", got, tc.review, res.Review)
			}
			if !strings.Contains(hcl, tc.want) {
				t.Errorf("want %q in output:\n%s", tc.want, hcl)
			}
		})
	}
}
