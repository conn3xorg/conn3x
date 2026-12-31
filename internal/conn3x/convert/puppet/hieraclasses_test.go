// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Each node of testdata/ctlhiera gets, from its Hiera, the classes OpenVox
// gave it, in the order OpenVox evaluated them, among the top-scope class
// and the node's own includes, with each host's facts; or stays for
// review, as OpenVox refused its catalog. Without -facts, a node whose
// classes a level per os.family sets stays for review, saying so.
func TestHieraClassesMatchOpenVox(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "ctlhiera.openvox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]struct {
		OK    bool
		Error string
		Order []string
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != 22 {
		t.Fatalf("OpenVox recorded %d nodes", len(want))
	}
	var nodes, quoted []string
	hostFacts := map[string]any{}
	debian := factsRecords(t)["facts-debian"]
	for k := range want {
		n := strings.TrimPrefix(k, "ctlhiera ")
		nodes, quoted = append(nodes, n), append(quoted, strconv.Quote(n))
		hostFacts[n] = map[string]any{"os": debian.OS}
	}
	inv := filepath.Join(t.TempDir(), "inventory.yaml")
	if err := os.WriteFile(inv, []byte("targets: ["+strings.Join(quoted, ", ")+"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Why OpenVox refused a catalog, as the converter says it.
	refused := map[string]string{
		"hash1":   "merges the classes by hash, which Puppet refuses for a list",
		"nodef1":  "no level sets for it, and lookup has no default, so Puppet refuses its catalog",
		"notype1": "undef as the data type, which Puppet refuses",
		"bad1":    "isn't a name Puppet takes for a class",
		"unk1":    "isn't in any module on the modulepath",
		"typed1":  "is one name, where the lookup asks for an Array",
	}
	for _, withFacts := range []bool{true, false} {
		factsFile := ""
		if withFacts {
			factsFile = writeFacts(t, hostFacts)
		}
		res, err := ConvertRepo(filepath.Join("testdata", "ctlhiera"), inv, factsFile)
		if err != nil {
			t.Fatal(err)
		}
		circuits := repoCircuits(t, res.HCL)
		for _, node := range nodes {
			w := want["ctlhiera "+node]
			var in []string
			for name, c := range circuits {
				if regexp.MustCompile(`(?m)^\s*"?` + regexp.QuoteMeta(node) + `"?\s+=`).MatchString(c.hosts) {
					in = append(in, name)
				}
			}
			var why []string
			for _, is := range res.Review {
				// A node definition's own review is its nodes'.
				if is.Task == "target "+node || strings.HasPrefix(is.Task, "node /^") && strings.HasPrefix(node, strings.TrimSuffix(strings.TrimPrefix(is.Task, "node /^"), "/")) ||
					len(in) == 1 && strings.HasPrefix(is.Task, "circuit "+in[0]+", ") {
					why = append(why, is.Reason)
				}
			}
			// The level per os.family sets classes, which these get, so
			// without -facts they stay for review.
			if !withFacts && slices.Contains(w.Order, "debian") {
				if len(in) > 0 || !strings.Contains(strings.Join(why, "\n"), "a fact of the host, which -facts gives") {
					t.Errorf("%s, no -facts: in %v, for review %q", node, in, why)
				}
				continue
			}
			if !w.OK {
				found := refused[node]
				inCircuit := len(in) == 1 && strings.Contains(circuits[in[0]].text, "TODO(convert): The catalog")
				if found == "" || len(in) > 0 && !inCircuit || !strings.Contains(strings.Join(why, "\n"), found) && (withFacts || !strings.Contains(strings.Join(why, "\n"), "-facts")) {
					t.Errorf("%s, -facts %v: OpenVox %q; the converter put it in %v, for review %q", node, withFacts, w.Error, in, why)
				}
				continue
			}
			if len(in) != 1 {
				t.Errorf("%s, -facts %v: in the circuits %v, for review %q", node, withFacts, in, why)
				continue
			}
			var got []string
			for _, m := range fixtureFile.FindAllStringSubmatch(circuits[in[0]].text, -1) {
				if !slices.Contains(got, m[1]) {
					got = append(got, m[1])
				}
			}
			if !slices.Equal(got, w.Order) {
				t.Errorf("%s, -facts %v: resources %v, OpenVox evaluated %v", node, withFacts, got, w.Order)
			}
		}
	}
}

// Without -inventory, classes Hiera sets on every node settle, and those it
// sets per certname leave the node definition for review; a key that
// looks like a secret, or holds one, is never shown, nor its classes.
func TestHieraClassesCases(t *testing.T) {
	hiera := "version: 5\nhierarchy:\n  - name: n\n    path: nodes/%{trusted.certname}.yaml\n  - name: c\n    path: common.yaml\n"
	mods := map[string]string{"modules/a/manifests/init.pp": "class a {\n  package { 'a': }\n}\n", "modules/b/manifests/init.pp": "class b {\n  package { 'b': }\n}\n",
		"modules/zzsecretclass/manifests/init.pp": "class zzsecretclass {\n  package { 'z': }\n}\n"}
	for _, c := range []struct {
		name, site, common, node string
		want                     []string // in a reason, a note or the circuit
	}{
		{"common", "node default { lookup('classes', Array[String], 'unique', []).include }\n", "classes: [a, b]\n", "",
			[]string{`circuit "a_b"`, "gave each node its classes when the control repo was converted"}},
		{"per certname", "node default { lookup('classes', Array[String], 'unique', []).include }\n", "classes: [a]\n", "classes: [b]\n",
			[]string{"the level data/nodes/{certname}.yaml sets by the certname of each host, which -inventory names; its nodes aren't in any circuit"}},
		{"top scope and a literal", "include b, lookup('classes')\nnode default { }\n", "classes: [a]\n", "",
			[]string{`circuit "b_a"`}},
		{"each at top scope", "lookup('classes').each |$c| { include $c }\nnode default { include b }\n", "classes: [a]\n", "",
			[]string{`circuit "a_b"`}},
		{"hiera_include at top scope", "hiera_include('classes')\nnode default { include b }\n", "classes: [a]\n", "",
			[]string{`circuit "a_b"`}},
		{"a secret key", "node default { lookup('db_password').include }\n", "db_password: [zzsecretclass]\n", "",
			[]string{"looks like a secret"}},
		{"a secret value", "node default { lookup('classes').include }\n", "classes: ['-----BEGIN RSA PRIVATE KEY-----zzsecretclass']\n", "",
			[]string{"gets its classes from Hiera's classes"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{"manifests/site.pp": c.site, "hiera.yaml": hiera, "data/common.yaml": c.common}
			if c.node != "" {
				files["data/nodes/web1.yaml"] = c.node
			}
			for p, s := range mods {
				files[p] = s
			}
			for p, s := range files {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res, err := ConvertRepo(dir, "", "")
			if err != nil {
				t.Fatal(err)
			}
			all := string(res.HCL)
			for _, is := range append(res.Review, res.Notes...) {
				all += is.Task + is.Reason
			}
			for _, w := range c.want {
				if !strings.Contains(all, w) {
					t.Errorf("no %q in:\n%s", w, all)
				}
			}
			if strings.Contains(all, "zzsecretclass") {
				t.Errorf("shows a class from a secret:\n%s", all)
			}
		})
	}
}
