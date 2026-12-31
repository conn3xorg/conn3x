// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Each node of the control repos testdata/ctlhiera, ctlhiera2, ctlhiera3
// and ctlflat gets, from its Hiera, the classes OpenVox gave it, in the
// order OpenVox evaluated them, among the top-scope class and the node's
// own includes, with each host's facts; or no circuit, with the reason,
// where OpenVox refused its catalog, or where the converter doesn't
// follow what it's written with, saying so. Without -facts, a node whose
// classes the level per os.family sets stays for review, saying -facts
// settles it.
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
	if len(want) != 107 {
		t.Fatalf("OpenVox recorded %d nodes", len(want))
	}
	envs := map[string][]string{}
	for k := range want {
		env, node, _ := strings.Cut(k, " ")
		envs[env] = append(envs[env], node)
	}
	debian := factsRecords(t)["facts-debian"]
	// What the converter doesn't follow, by a word of why.
	unread := map[string]string{
		"ctlhiera2 p1": "after a statement on the same line", "ctlhiera2 p2": "after a statement on the same line",
		"ctlhiera2 o3": "lookup_options the converter doesn't read", "ctlhiera2 o4": "lookup_options the converter doesn't read",
		"ctlhiera2 x1":  "a data type other than Array",
		"ctlhiera3 hi1": "hiera_include with a default", "ctlhiera3 hi2": "hiera_include with a default", "ctlhiera3 hi3": "hiera_include with a default",
		"ctlhiera3 in1": "code other than include", "ctlhiera3 in2": "node-scope variable", "ctlhiera3 in3": "iterates with each",
		"ctlhiera3 in10": "where a value goes", "ctlhiera3 in11": "calls hiera_include",
	}
	for _, env := range slices.Sorted(maps.Keys(envs)) {
		nodes := envs[env]
		var quoted []string
		hostFacts := map[string]any{}
		for _, n := range nodes {
			quoted = append(quoted, strconv.Quote(n))
			hostFacts[n] = map[string]any{"os": debian.OS}
		}
		inv := filepath.Join(t.TempDir(), "inventory.yaml")
		if err := os.WriteFile(inv, []byte("targets: ["+strings.Join(quoted, ", ")+"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, withFacts := range []bool{true, false} {
			factsFile := ""
			if withFacts {
				factsFile = writeFacts(t, hostFacts)
			}
			res, err := ConvertRepo(filepath.Join("testdata", env), inv, factsFile)
			if err != nil {
				t.Fatal(err)
			}
			circuits := repoCircuits(t, res.HCL)
			for _, node := range nodes {
				w := want[env+" "+node]
				var in []string
				for name, c := range circuits {
					if regexp.MustCompile(`(?m)^\s*"?` + regexp.QuoteMeta(node) + `"?\s+=`).MatchString(c.hosts) {
						in = append(in, name)
					}
				}
				var why []string
				for _, is := range res.Review {
					// A node definition's own review is its nodes'.
					if is.Task == "target "+node || is.Task == "node '"+node+"'" || strings.HasPrefix(is.Task, "node /^") && strings.HasPrefix(node, strings.TrimSuffix(strings.TrimPrefix(is.Task, "node /^"), "/")) ||
						len(in) == 1 && strings.HasPrefix(is.Task, "circuit "+in[0]+", ") {
						why = append(why, is.Reason)
					}
				}
				reasons := strings.Join(why, "\n")
				refused := len(in) == 1 && strings.Contains(circuits[in[0]].text, "TODO(convert): The catalog")
				switch {
				case unread[env+" "+node] != "":
					if len(in) > 0 || !strings.Contains(reasons, unread[env+" "+node]) {
						t.Errorf("%s %s, -facts %v: in %v, for review %q, want one that says %q", env, node, withFacts, in, why, unread[env+" "+node])
					}
				case !withFacts && strings.Contains(reasons, "a fact of the host, which -facts gives"):
					if len(in) > 0 {
						t.Errorf("%s %s, no -facts: in %v, for review %q", env, node, in, why)
					}
				case !w.OK:
					// Refused with the reason, or left for review.
					if len(in) > 0 && !refused || len(why) == 0 && !refused {
						t.Errorf("%s %s, -facts %v: OpenVox %q; the converter put it in %v, for review %q", env, node, withFacts, w.Error, in, why)
					}
				case len(w.Order) == 0:
					if len(in) > 0 {
						t.Errorf("%s %s, -facts %v: OpenVox declared nothing, the converter put it in %v", env, node, withFacts, in)
					}
				case len(in) != 1:
					t.Errorf("%s %s, -facts %v: in the circuits %v, for review %q", env, node, withFacts, in, why)
				default:
					var got []string
					for _, m := range fixtureFile.FindAllStringSubmatch(circuits[in[0]].text, -1) {
						if !slices.Contains(got, m[1]) {
							got = append(got, m[1])
						}
					}
					if !slices.Equal(got, w.Order) {
						t.Errorf("%s %s, -facts %v: resources %v, OpenVox evaluated %v", env, node, withFacts, got, w.Order)
					}
				}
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
		{"interpolated", "node default { lookup('classes').include }\n", "classes: [\"%{lookup('first')}\", b]\nfirst: a\n", "",
			[]string{`circuit "a_b"`}},
		// Filled once, as OpenVox fills it: a class Puppet can't name.
		{"interpolated once", "node default { lookup('classes').include }\n", "classes: [\"%{literal('%')}{lookup('first')}\"]\nfirst: a\n", "",
			[]string{"isn't a name Puppet takes for a class"}},
		{"interpolated per host", "node default { lookup('classes').include }\n", "classes: [\"%{facts.role}\"]\n", "",
			[]string{"interpolates %{facts.role}, which reads the host's facts, which -facts gives"}},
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

// A data file a placeholder level matches first, such as common.yaml
// under a flat %{trusted.certname}.yaml, is every host's at its own
// level, as ctlflat records, so a value only it sets settles for -class.
func TestFlatDatadirCommon(t *testing.T) {
	res, err := convertRepo(t, map[string]string{
		"hiera.yaml":                  "version: 5\nhierarchy:\n  - name: n\n    path: \"%{trusted.certname}.yaml\"\n  - name: c\n    path: common.yaml\n",
		"data/common.yaml":            "a::pkgs: [x, y]\n",
		"modules/a/manifests/init.pp": "class a (Array $pkgs = []) {\n  package { $pkgs: }\n}\n"})
	if err != nil || len(res.Review) > 0 || !strings.Contains(string(res.HCL), `step "package_y"`) {
		t.Errorf("%v, review %v\n%s", err, res.Review, res.HCL)
	}
}

// A long list of classes from Hiera costs each name a few steps, not the
// list's length: 100,000 names, every one a class Puppet can't find.
func TestHieraClassesBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("classes:\n")
	for i := range 100_000 {
		b.WriteString("  - c" + strconv.Itoa(i) + "\n")
	}
	dir := t.TempDir()
	for p, s := range map[string]string{"manifests/site.pp": "node default { lookup('classes').include }\n", "data/common.yaml": b.String(),
		"hiera.yaml": "version: 5\nhierarchy:\n  - name: c\n    path: common.yaml\n"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	if _, err := ConvertRepo(dir, "", ""); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); !slowInstrumented() && d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}
