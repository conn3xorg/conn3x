// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A default built from others with {{ name }} becomes a nullable variable
// and a local that builds it, which steps read. Anything more stays fixed.
func TestDefaultInterpolation(t *testing.T) {
	// It tests a translation; under the rule only a name bound itself to
	// a literal list of plain values goes into a list argument, so these
	// family and built lists would be withheld (#2220 rescan 60).
	noFreeTextRule(t)
	const install = "- name: Install\n  package: {name: \"{{ pkg }}\"}\n"
	for _, tc := range []struct {
		name, defaults string
		want           []string // in main.circuit.hcl and variables.tf, spaces folded; nil when it stays
	}{
		{"scalar", "ver: '1.2'\npkg: \"app-{{ ver }}\"\n", []string{
			`name = local.pkg`,
			`variable "pkg" { type = string default = null`,
			`pkg = var.pkg != null ? var.pkg : "app-${var.ver}"`,
			`condition = !strcontains(var.ver, ",")`,
			`condition = var.pkg == null || !strcontains(var.pkg, ",")`,
		}},
		{"list", "edition: ce\npkg:\n  - \"docker-{{ edition }}\"\n  - \"docker-{{edition}}-cli\"\n  - containerd.io\n", []string{
			`for_each = local.pkg package { name = item.value }`,
			`variable "pkg" { type = list(string) default = null`,
			`pkg = var.pkg != null ? var.pkg : [ "docker-${var.edition}", "docker-${var.edition}-cli", "containerd.io", ]`,
			`condition = !strcontains(var.edition, ",")`,
		}},
		{"chain", "pkg: \"{{ b }}-x\"\nb: \"{{ c }}-y\"\nc: z\n", []string{
			`name = local.pkg`,
			`pkg = var.pkg != null ? var.pkg : "${local.b}-x"`,
			`b = var.b != null ? var.b : "${var.c}-y"`,
			`condition = !strcontains(var.c, ",")`,
		}},
		{"escape", "ver: v1\npkg: \"${x}%{y}-{{ ver }}\"\n", []string{
			`pkg = var.pkg != null ? var.pkg : "$${x}%%{y}-${var.ver}"`,
		}},
		{"filter", "ver: V1\npkg: \"app-{{ ver | lower }}\"\n", nil},
		{"cycle", "pkg: \"{{ b }}\"\nb: \"{{ pkg }}-x\"\n", nil},
		{"bare cycle", "pkg: \"{{ b }}\"\nb: \"{{ pkg }}\"\n", nil},
		{"long cycle", "pkg: \"{{ b }}\"\nb: \"{{ c }}\"\nc: \"{{ pkg }}\"\n", nil},
		{"chain backwards", "c: z\nb: \"{{ c }}-y\"\npkg: \"{{ b }}-x\"\n", []string{
			`name = local.pkg`,
			`pkg = var.pkg != null ? var.pkg : "${local.b}-x"`,
			`b = var.b != null ? var.b : "${var.c}-y"`,
		}},
		{"comma after", "ver: v1\npkg: \"{{ ver }},extra\"\n", nil},
		{"statement after", "ver: v1\npkg: \"{{ ver }}{% if ver %}y{% endif %}\"\n", nil},
		{"list waits", "pkg:\n  - \"{{ b }}-1\"\nb: \"{{ c }}\"\nc: z\n", []string{
			`for_each = local.pkg package { name = item.value }`,
			`variable "pkg" { type = list(string) default = null`,
			`b = var.b != null ? var.b : var.c`,
			`pkg = var.pkg != null ? var.pkg : [ "${local.b}-1", ]`,
		}},
		{"self", "pkg: \"x-{{ pkg }}\"\n", nil},
		{"fact", "pkg: \"app-{{ ansible_facts.architecture }}\"\n", nil},
		{"bool", "on_: true\npkg: \"app-{{ on_ }}\"\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ConvertRole(writeRole(t, map[string]string{"defaults/main.yml": tc.defaults, "tasks/main.yml": install}))
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == nil {
				v := string(res.Files["variables.tf"])
				if len(res.Review) != 1 || !strings.Contains(v, `Default "pkg" (defaults/main.yml line `) || !strings.Contains(v, "is a Jinja expression, which the converter can't carry over") || strings.Contains(v, "locals") {
					t.Errorf("review %+v, want it to stay:\n%s", res.Review, v)
				}
				return
			}
			if len(res.Review) != 0 {
				t.Fatalf("review %+v", res.Review)
			}
			got := strings.Join(strings.Fields(string(res.Files["main.circuit.hcl"])+string(res.Files["variables.tf"])), " ")
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("want %s in:\n%s", w, got)
				}
			}
		})
	}
}

// A default built from others can't go in a path: a validation on its
// variable can't check the value its local builds.
func TestDefaultInterpolationPath(t *testing.T) {
	res, err := ConvertRole(writeRole(t, map[string]string{
		"defaults/main.yml": "name: app\ndir: \"/opt/{{ name }}\"\n",
		"tasks/main.yml":    "- name: Dir\n  file: {path: \"{{ dir }}\", state: directory}\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, `path refers to the role default "dir", which is built from other defaults`) {
		t.Errorf("review %+v", res.Review)
	}
}

// Computed defaults are kept, and written to variables.tf, in the order
// full passes over them in file order would keep them: one that a kept
// default frees is tried later in the same pass when it comes after it,
// and in the next pass when it comes before (#2382, #2384).
func TestDefaultInterpolationOrder(t *testing.T) {
	// Pass 1 keeps c2, c3, c5 and c7; pass 2 keeps c1 and c4, then c6,
	// which comes after c1; pass 3 keeps c0.
	res, _ := filledIn(t, map[string]string{
		"defaults/main.yml": "c0: \"{{ c1 }}-0\"\nc1: \"{{ c2 }}-1\"\nc2: \"{{ base }}-2\"\nc3: \"{{ c2 }}-3\"\nc4: \"{{ c5 }}-4\"\nc5: \"{{ c3 }}-5\"\nc6: \"{{ c1 }}-6\"\nc7: \"{{ base }}-7\"\nbase: x\n",
		"tasks/main.yml":    "- package: {name: \"{{ c0 }}{{ c4 }}{{ c6 }}{{ c7 }}\"}\n",
	})
	want := []string{"base", "c2", "c3", "c5", "c7", "c1", "c4", "c6", "c0"}
	var got []string
	for _, l := range strings.Split(string(res.Files["variables.tf"]), "\n") {
		if n, ok := strings.CutPrefix(l, `variable "`); ok && slices.Contains(want, strings.TrimSuffix(n, `" {`)) {
			got = append(got, strings.TrimSuffix(n, `" {`))
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("variables.tf order:\n got %v\nwant %v", got, want)
	}
}

// jinjaBlocks finds what the regexp it replaced found (#2384).
func TestJinjaBlocks(t *testing.T) {
	re := regexp.MustCompile(`(?s)\{\{(.*?)\}\}`)
	rnd := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		var b strings.Builder
		for range rnd.IntN(24) {
			b.WriteString([]string{"{", "}", "a", "\n", " ", "\xff", "é", "{{", "}}"}[rnd.IntN(9)])
		}
		s := b.String()
		if got, want := jinjaBlocks(s), re.FindAllStringSubmatchIndex(s, -1); !reflect.DeepEqual(got, want) {
			t.Fatalf("%q: got %v, want %v", s, got, want)
		}
	}
}

// A default whose value would take the defaults built from others past
// maxDefaultBytes, text after its last {{ }} included, stays, and says
// why (#2386).
func TestDefaultInterpolationBudget(t *testing.T) {
	defer func(b int) { maxDefaultBytes = b }(maxDefaultBytes)
	maxDefaultBytes = 10
	res, _ := filledIn(t, map[string]string{"defaults/main.yml": "ver: abcdefgh\npkg: \"{{ ver }}-xyz\"\nb: \"{{ ver }}\"\n", "tasks/main.yml": "- package: {name: \"{{ pkg }}\"}\n- package: {name: \"{{ b }}\"}\n"})
	v := string(res.Files["variables.tf"])
	if !strings.Contains(v, `variable "b" {`) || !strings.Contains(v, `Default "pkg" (defaults/main.yml line 2) fills in, with the defaults it's built from, to more than the 0 MiB`) {
		t.Errorf("want b kept and pkg withheld for its size:\n%s", v)
	}

	// What's built on one withheld for its size is withheld for it too,
	// before it or after, and a task that reads one says so; one that
	// stops first on something else says that (#2388).
	res, _ = filledIn(t, map[string]string{
		"defaults/main.yml": "top: \"{{ pkg }}\"\nver: abcdefgh\npkg: \"{{ ver }}-xyz\"\nup: \"{{ top }}\"\nother: \"{{ ver | lower }}{{ pkg }}\"\n",
		"tasks/main.yml":    "- package: {name: \"{{ up }}\"}\n- package: {name: \"{{ other }}\"}\n",
	})
	v = string(res.Files["variables.tf"])
	for _, k := range []string{"top", "pkg", "up"} {
		if !strings.Contains(v, fmt.Sprintf(`Default %q (defaults/main.yml line `, k)) || !regexp.MustCompile(fmt.Sprintf(`Default %q \(defaults/main.yml line \d\) fills in, with the defaults`, k)).MatchString(v) {
			t.Errorf("want %s withheld for its size:\n%s", k, v)
		}
	}
	if !strings.Contains(v, `Default "other" (defaults/main.yml line 5) is a Jinja expression`) {
		t.Errorf("want other withheld as a Jinja expression:\n%s", v)
	}
	if len(res.Review) != 2 || res.Review[0].Reason != `name refers to the role default "up"; it fills in, with the defaults it's built from, to more than the 0 MiB the converter keeps of a role's defaults` || strings.Contains(res.Review[1].Reason, "MiB") {
		t.Errorf("review %+v", res.Review)
	}
}

// One that waits on a default withheld for its size, and whose last read
// stopped first on another name, is withheld for its size too when what
// it read before that no longer fits what's left: read again, it would
// stop there (#2397).
func TestDefaultInterpolationBudgetLeft(t *testing.T) {
	defer func(b int) { maxDefaultBytes = b }(maxDefaultBytes)
	maxDefaultBytes = 20
	// w reads x's 8 bytes, then stops on q, which never resolves; k1 and
	// k2 then leave 4 bytes, and huge needs 24.
	res, _ := filledIn(t, map[string]string{
		"defaults/main.yml": "w: \"{{ x }}{{ q }}{{ huge }}\"\nx: abcdefgh\nq: \"{{ q }}\"\nk1: \"{{ x }}\"\nk2: \"{{ x }}\"\nhuge: \"{{ x }}{{ x }}{{ x }}\"\n",
		"tasks/main.yml":    "- package: {name: \"{{ w }}\"}\n- package: {name: \"{{ k1 }}\"}\n- package: {name: \"{{ k2 }}\"}\n",
	})
	v := string(res.Files["variables.tf"])
	for _, k := range []string{"w", "huge"} {
		if !regexp.MustCompile(fmt.Sprintf(`Default %q \(defaults/main.yml line \d\) fills in, with the defaults`, k)).MatchString(v) {
			t.Errorf("want %s withheld for its size:\n%s", k, v)
		}
	}
	if !strings.Contains(v, `Default "q" (defaults/main.yml line 3) is a Jinja expression`) || !strings.Contains(v, `variable "k2" {`) {
		t.Errorf("want q withheld as a Jinja expression, and k2 kept:\n%s", v)
	}
}
