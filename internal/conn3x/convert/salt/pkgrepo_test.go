// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/modules/pkg"
	"github.com/opentofu/opentofu/internal/conn3x/modules/repo"
)

// The converted steps of pkgrepo.written and pkgrepo.rpm hold what Salt
// wrote, which salt.gen.py read into pkgrepo.salt.json on Debian and
// pkgrepo-rpm.salt.json on Rocky Linux: the same URL, suite and
// components as Salt's deb line, signed by the key Salt put at its
// signed-by path, and on dnf the same .repo file, with the same baseurl
// and gpgcheck=1, and a key named as its gpgkey.
func TestRepositoryMatchesSalt(t *testing.T) {
	var apt map[string]any
	res, steps := convertedSteps(t, "pkgrepo.written", "pkgrepo.salt.json", &apt)
	// Each step has a note naming the file Salt wrote its line in, in order.
	var lists []string
	for _, n := range res.Notes {
		if l, ok := strings.CutPrefix(n.Reason, "Delete the line Salt wrote in "); ok {
			lists = append(lists, l[:strings.Index(l, " once")])
		}
	}
	if len(lists) != len(steps) {
		t.Fatalf("%d steps, notes on %q", len(steps), lists)
	}
	for i, s := range steps {
		list := lists[i]
		lines, _ := apt[list].([]any)
		if len(lines) != 1 {
			t.Errorf("%s: Salt wrote %v in %s", s.str("name", ""), lines, list)
			continue
		}
		f := strings.Fields(lines[0].(string))
		signedBy := strings.TrimSuffix(strings.TrimPrefix(f[1], "[signed-by="), "]")
		var suites, comps []string
		for _, v := range s.args["suites"].AsValueSlice() {
			suites = append(suites, v.AsString())
		}
		if v, ok := s.args["components"]; ok {
			for _, c := range v.AsValueSlice() {
				comps = append(comps, c.AsString())
			}
		}
		if f[0] != "deb" || f[2] != s.str("url", "") || !slices.Equal(suites, f[3:4]) || !slices.Equal(comps, f[4:]) {
			t.Errorf("%s: url %s, suites %q, components %q; Salt wrote %q", s.str("name", ""), s.str("url", ""), suites, comps, lines[0])
		}
		sum := sha256.Sum256(res.Files[s.keyFile])
		if apt[signedBy] != hex.EncodeToString(sum[:]) {
			t.Errorf("%s: key %s isn't the one Salt put at %s", s.str("name", ""), s.keyFile, signedBy)
		}
	}
	if len(steps) != 2 {
		t.Errorf("%d steps", len(steps))
	}
	var rpm map[string][]string
	_, steps = convertedSteps(t, "pkgrepo.rpm", "pkgrepo-rpm.salt.json", &rpm)
	for _, s := range steps {
		r := repo.Repo{Name: s.str("name", ""), URL: s.str("url", ""), Key: "k"}
		for p := range r.Files(pkg.RPM) {
			if !strings.HasPrefix(p, "/etc/yum.repos.d/") {
				continue
			}
			got := map[string]string{}
			for _, l := range rpm[p] {
				if k, v, ok := strings.Cut(l, "="); ok {
					got[k] = v
				}
			}
			if got["baseurl"] != r.URL || got["gpgcheck"] != "1" || got["enabled"] != "1" || path.Base(got["gpgkey"]) != path.Base(s.keyFile) {
				t.Errorf("%s: url %s, key %s; Salt wrote %s as %q", r.Name, r.URL, s.keyFile, p, rpm[p])
			}
			delete(rpm, p)
		}
	}
	if len(rpm) > 0 || len(steps) != 2 {
		t.Errorf("%d steps; no step writes %q", len(steps), rpm)
	}
}

// A key URL with a user name and password in it is shown without them.
func TestRepositoryKeyURLUserinfo(t *testing.T) {
	res, err := Convert(writeTree(t, map[string]string{"a.sls": `rpm:
  pkgrepo.managed:
    - name: priv
    - baseurl: https://example.com/el9
    - gpgcheck: 1
    - gpgkey: https://user:hunter2@example.com/key
deb:
  pkgrepo.managed:
    - name: deb [signed-by=/etc/apt/keyrings/k.asc] https://apt.example.com/k stable main
    - key_url: https://user:hunter3@apt.example.com/k.asc
`}), "a")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range res.Review {
		got[r.Task] = r.Reason
	}
	for task, want := range map[string]string{
		"rpm (pkgrepo.managed)": "save https://example.com/key as files/key in the state tree",
		"deb (pkgrepo.managed)": "save https://apt.example.com/k.asc as files/k.asc in the state tree",
	} {
		if !strings.Contains(got[task], want) {
			t.Errorf("%s: %q, want %q", task, got[task], want)
		}
	}
	if strings.Contains(string(res.HCL), "hunter") {
		t.Errorf("a key URL's password is in the output:\n%s", res.HCL)
	}
}

// A login or other secret in a URL the circuit would hold sends the state
// to review, with a reason naming the field and never the value.
func TestURLSecrets(t *testing.T) {
	sls := `rpm:
  pkgrepo.managed:
    - name: priv
    - baseurl: https://user:hunter1@example.com/el9
    - gpgcheck: 1
    - gpgkey: https://example.com/k.asc
deb:
  pkgrepo.managed:
    - name: deb [signed-by=/etc/apt/keyrings/k.asc] https://user:hunter2@apt.example.com/k stable main
    - key_url: https://example.com/k.asc
token-user:
  pkgrepo.managed:
    - name: priv2
    - baseurl: https://tok3n@example.com/el9
    - gpgcheck: 1
    - gpgkey: https://example.com/k.asc
"deb [signed-by=/etc/apt/keyrings/k.asc] https://user:hunter9@apt.example.com/k stable main":
  pkgrepo.managed:
    - key_url: https://example.com/k.asc
mirror:
  pkgrepo.managed:
    - name: m
    - baseurl: https://example.com/el9
    - mirrorlist: https://user:hunter3@example.com/m
    - gpgcheck: 1
    - gpgkey: https://example.com/k.asc
ftp:
  pkgrepo.managed:
    - name: m2
    - baseurl: ftp://user:hunter4@example.com/el9
    - gpgcheck: 1
    - gpgkey: https://example.com/k.asc
src:
  file.managed:
    - name: /x
    - source: ftp://user:hunter5@example.com/x
bad-url:
  file.managed:
    - name: /y
    - source: https://user:hunter0@exa%zzmple.com/x
cron:
  cron.present:
    - name: curl -s https://user:hunter6@example.com/ping
git-ssh:
  git.latest:
    - name: ssh://git:hunter7@example.com/r.git
    - target: /srv/r
git-https:
  git.latest:
    - name: https://git:hunter8@example.com/r.git
    - target: /srv/r
`
	key := "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----\n"
	res, err := Convert(writeTree(t, map[string]string{"a.sls": sls, "files/k.asc": key}), "a")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range res.Review {
		got[r.Task] = r.Reason
	}
	for task, want := range map[string]string{
		"rpm (pkgrepo.managed)":        "has a login or other secret in its baseurl",
		"deb (pkgrepo.managed)":        "has a login or other secret in its name",
		"token-user (pkgrepo.managed)": "has a login or other secret in its baseurl",
		"deb [signed-by=/etc/apt/keyrings/k.asc] …apt.example.com/k stable main (pkgrepo.managed)": "has an ID that looks like it holds a secret",
		"mirror (pkgrepo.managed)": "sets mirrorlist, and a repository step has one baseurl",
		"ftp (pkgrepo.managed)":    "has a login or other secret in its baseurl",
		"src (file.managed)":       "has a source that looks like it holds a secret",
		"bad-url (file.managed)":   "has a source that looks like it holds a secret",
		"cron (cron.present)":      "has a command that looks like it holds a secret",
		"git-ssh (git.latest)":     "has a name that looks like it holds a secret",
		"git-https (git.latest)":   "repo must not hold a user name or password",
	} {
		if !strings.Contains(got[task], want) {
			t.Errorf("%s: reason %q, want %q", task, got[task], want)
		}
	}
	if res.Converted != 0 {
		t.Errorf("converted %d", res.Converted)
	}
	var reviews strings.Builder
	for _, r := range append(res.Review, res.Notes...) {
		reviews.WriteString(r.Task + r.Reason)
	}
	for _, out := range []string{string(res.HCL), reviews.String()} {
		if strings.Contains(out, "hunter") || strings.Contains(out, "tok3n") {
			t.Errorf("a password is in the output:\n%s", out)
		}
	}
}

// A private key in contents, as text or a list, stays for review, and a
// state ID that looks like a secret is masked in every reason, note and
// comment that names it as a requisite's target.
func TestSecretContentsAndRequisiteTargets(t *testing.T) {
	const id = "https://u:hunter9@example.com/x"
	sls := `include:
  - b
key:
  file.managed:
    - name: /etc/k
    - contents: |
        -----BEGIN RSA PRIVATE KEY-----
        MIIEhunter
        -----END RSA PRIVATE KEY-----
key-list:
  file.managed:
    - name: /etc/k2
    - contents:
      - x
      - "-----BEGIN OPENSSH PRIVATE KEY----- hunter"
'` + id + `':
  cmd.run:
    - name: true
`
	for _, k := range []string{"require", "watch", "onchanges", "listen", "prereq", "onfail", "use"} {
		sls += fmt.Sprintf("by-%s:\n  cmd.run:\n    - name: echo\n    - %s:\n      - cmd: '%s'\n", k, k, id)
		if k != "use" {
			sls += fmt.Sprintf("in-%s:\n  cmd.run:\n    - name: echo\n    - %s_in:\n      - cmd: '%s'\n", k, k, id)
		}
	}
	sls += fmt.Sprintf("in-use:\n  cmd.run:\n    - name: echo\n    - use_in:\n      - cmd: '%s'\n", id)
	sls += fmt.Sprintf("bare:\n  service.running:\n    - name: s\n    - watch:\n      - '%s'\n", id)
	res, err := Convert(writeTree(t, map[string]string{"a.sls": sls, "b.sls": "'" + id + "':\n  cmd.run:\n    - name: true\n"}), "a")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range res.Review {
		got[r.Task] = r.Reason
	}
	var out strings.Builder
	out.Write(res.HCL)
	for _, r := range append(res.Review, res.Notes...) {
		out.WriteString(r.Task + r.Reason)
	}
	for _, task := range []string{"key (file.managed)", "key-list (file.managed)"} {
		if !strings.Contains(got[task], "has contents that look like they hold a secret") {
			t.Errorf("%s: reason %q", task, got[task])
		}
	}
	if strings.Contains(out.String(), "hunter") {
		t.Errorf("a secret is in the output:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "…example.com/x") {
		t.Errorf("no masked target in the output:\n%s", out.String())
	}
}

// A key saved where the converter asks, in files/ beside a top-level SLS,
// lands in files/ beside the circuit once, not in files/files/; so does any
// source in the tree's own files/, unless the tree also has a file at the
// same path without it, which would land there too.
func TestTreeFilesNotDoubled(t *testing.T) {
	sls := `rpm:
  pkgrepo.managed:
    - name: c3x
    - baseurl: https://rpm.example.com/el9
    - gpgcheck: 1
    - gpgkey: https://rpm.example.com/RPM-GPG-KEY-c3x
`
	key := "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----\n"
	for _, tc := range []struct {
		tree map[string]string
		want string
	}{
		{map[string]string{"a.sls": sls, "files/RPM-GPG-KEY-c3x": key}, "files/RPM-GPG-KEY-c3x"},
		{map[string]string{"a.sls": sls, "files/RPM-GPG-KEY-c3x": key, "RPM-GPG-KEY-c3x": key}, "files/files/RPM-GPG-KEY-c3x"},
	} {
		res, err := Convert(writeTree(t, tc.tree), "a")
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Review) > 0 || len(res.Files) != 1 || res.Files[tc.want] == nil || !strings.Contains(string(res.HCL), `file("${path.module}/`+tc.want+`")`) {
			t.Errorf("%d files in the tree: review %v, files %v, want %s, circuit:\n%s", len(tc.tree), res.Review, slices.Collect(maps.Keys(res.Files)), tc.want, res.HCL)
		}
	}
}
