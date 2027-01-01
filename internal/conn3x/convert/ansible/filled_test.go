// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// filledIn converts a tree of files whose playbook is site.yml, or whose
// role is the tree, and reports what it wrote and how long it took.
func filledIn(t *testing.T, files map[string]string) (Result, time.Duration) {
	t.Helper()
	dir := t.TempDir()
	for p, src := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	var res Result
	var err error
	if _, ok := files["site.yml"]; ok {
		res, err = ConvertWith(filepath.Join(dir, "site.yml"), Options{})
	} else {
		res, err = ConvertRole(dir)
	}
	if err != nil {
		t.Fatal(err)
	}
	return res, time.Since(start)
}

// workLimit sets worked until the func it returns is called, and fails
// the test as soon as the walks take more than limit steps, so a quadratic
// fails fast on any machine, busy or not.
func workLimit(t *testing.T, name string, limit int) (done func()) {
	t.Helper()
	n := 0
	worked = func(k int) {
		if n += k; n > limit {
			worked = nil
			t.Fatalf("%s: more than %d steps", name, limit)
		}
	}
	t.Cleanup(func() { worked = nil })
	return func() { worked = nil }
}

// Trees that made the fill this rule replaced slow convert in bounded
// time (#2220 rescans 50 to 52). The bounds are loose, for a slow CI
// machine.
func TestConvertBounded(t *testing.T) {
	files := map[string]string{}
	var roles strings.Builder
	roles.WriteString("- hosts: web\n  roles:\n")
	for r := range 50 {
		fmt.Fprintf(&roles, "    - role: svc%d\n", r)
		files[fmt.Sprintf("roles/svc%d/defaults/main.yml", r)] = fmt.Sprintf("svc%d_conf_dir: /etc/svc%d\nsvc%d_name: svc%d\n", r, r, r, r)
		var tasks strings.Builder
		for g := range 12 {
			fmt.Fprintf(&tasks, "- name: dirs %d\n  file: {path: \"{{ item.path }}\", owner: \"{{ item.owner }}\", state: directory}\n  loop:\n", g)
			for i := range 4 {
				fmt.Fprintf(&tasks, "    - {name: \"dir-%d-%d-%d\", path: \"/srv/svc%d/data%d%d\", owner: \"svc%d\"}\n", r, g, i, r, g, i, r)
			}
			fmt.Fprintf(&tasks, "- name: conf %d\n  template: {src: svc.conf.j2, dest: \"{{ svc%d_conf_dir }}/{{ svc%d_name }}-%d.conf\"}\n", g, r, r, g)
		}
		files[fmt.Sprintf("roles/svc%d/tasks/main.yml", r)] = tasks.String()
	}
	files["site.yml"] = roles.String()
	if _, took := filledIn(t, files); !slowInstrumented() && took > 20*time.Second {
		t.Errorf("50 roles: took %v", took)
	}

	var fan strings.Builder
	fan.WriteString("b: &b [")
	for i := range 2000 {
		fmt.Fprintf(&fan, "\"v-%d:x\", ", i)
	}
	fan.WriteString("]\n")
	for i := range 500 {
		fmt.Fprintf(&fan, "k%d: *b\n", i)
	}
	if _, took := filledIn(t, map[string]string{"vars/main.yml": fan.String(), "tasks/main.yml": "- shell: \"echo {{ k1 }}\"\n"}); !slowInstrumented() && took > 20*time.Second {
		t.Errorf("alias fan-out: took %v", took)
	}

	// Many values in many spans, and in one span of a long text, are
	// read in bounded time (#2220 rescan 51's n2 and n1).
	var spans, many strings.Builder
	spans.WriteString("- hosts: web\n  vars:\n    y:\n")
	for i := range 1000 {
		fmt.Fprintf(&spans, "      - \"a-%d\"\n", i)
	}
	many.WriteString(spans.String())
	spans.WriteString("  tasks:\n    - shell: \"" + strings.Repeat("{{ y }} ", 2000) + "\"\n")
	many.WriteString("  tasks:\n    - shell: \"" + strings.Repeat("x", 1<<20) + " {{ y }}\"\n")
	// The fill built each value into the text, gigabytes here, which the
	// memory bound counts on any machine. The time is a loose backstop for
	// a hang: the long text takes about 3 s, and over 25 s on a busy one.
	for name, src := range map[string]string{"spans": spans.String(), "long text": many.String()} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, took := filledIn(t, map[string]string{"site.yml": src})
		runtime.ReadMemStats(&after)
		if !slowInstrumented() && took > 120*time.Second {
			t.Errorf("%s: took %v", name, took)
		}
		if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; !slowInstrumented() && mb > 1000 {
			t.Errorf("%s: allocated %d MB", name, mb)
		}
	}

	// Many steps share one scan of the play's vars: a 1 MiB var and 1,000
	// tasks convert in bounded time (rescan 52's m1_steps).
	var steps strings.Builder
	steps.WriteString("- hosts: web\n  gather_facts: false\n  vars:\n    big: \"" + strings.Repeat("x", 1<<20) + "\"\n  tasks:\n")
	for i := range 1000 {
		fmt.Fprintf(&steps, "    - file: {path: \"/srv/{{ a%d }}\", state: directory}\n", i)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "site.yml"), []byte(steps.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := ConvertWith(filepath.Join(dir, "site.yml"), Options{}); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); !slowInstrumented() && took > 60*time.Second {
		t.Errorf("1,000 steps over a 1 MiB var: took %v", took)
	}

	// A chain of 20,000 defaults, each built from the next, converts in
	// bounded time: each is tried again only once the next is kept, not
	// once a pass (#2207: 6,000 took 14 s, 20,000 over 90 s).
	var links strings.Builder
	for i := 1; i < 20000; i++ {
		fmt.Fprintf(&links, "d%d: \"{{ d%d }}\"\n", i, i+1)
	}
	links.WriteString("d20000: app\n")
	// The walks take about five steps a default (100,000 here), where a
	// pass each would try 200 million; the time is a loose backstop.
	done := workLimit(t, "chain of 20,000 defaults", 10*20_000)
	res, took := filledIn(t, map[string]string{"defaults/main.yml": links.String(), "tasks/main.yml": "- package: {name: \"{{ d1 }}\"}\n"})
	done()
	if !slowInstrumented() && took > 60*time.Second {
		t.Errorf("chain of 20,000 defaults: took %v", took)
	}
	if v := string(res.Files["variables.tf"]); !strings.Contains(v, `variable "d1" {`) || strings.Contains(v, `Default "d1"`) {
		t.Errorf("chain of 20,000 defaults: d1 isn't kept")
	}

	// One default naming every link of a 2,000-link chain, which resolves
	// from its far end, converts in bounded time: it's tried again each
	// time a link is kept, and each try read it in time quadratic in its
	// length (#2384: 2,000 took 49 s).
	var named strings.Builder
	named.WriteString("all: \"")
	for i := 1; i <= 2000; i++ {
		fmt.Fprintf(&named, "{{ d%d }}-", i)
	}
	named.WriteString("\"\n")
	for i := 1; i < 2000; i++ {
		fmt.Fprintf(&named, "d%d: \"{{ d%d }}\"\n", i, i+1)
	}
	named.WriteString("d2000: app\n")
	res, took = filledIn(t, map[string]string{"defaults/main.yml": named.String(), "tasks/main.yml": "- package: {name: \"{{ all }}\"}\n"})
	if !slowInstrumented() && took > 10*time.Second {
		t.Errorf("one default naming a chain of 2,000: took %v", took)
	}
	if v := string(res.Files["variables.tf"]); !strings.Contains(v, `variable "all" {`) || strings.Contains(v, `Default "all"`) {
		t.Errorf("one default naming a chain of 2,000: all isn't kept")
	}

	// Defaults that each name every later one double in size down the
	// file, so 32 held 4 GiB: past maxDefaultBytes the rest are withheld,
	// in bounded time and memory (#2386: 28 took 7 s and 3 GB, 32 took
	// 150 s and 10.6 GB).
	for _, n := range []int{32, 40} {
		var doubling strings.Builder
		for i := 1; i <= n; i++ {
			fmt.Fprintf(&doubling, "d%d: \"", i)
			for j := i + 1; j <= n; j++ {
				fmt.Fprintf(&doubling, "{{ d%d }}", j)
			}
			doubling.WriteString("x\"\n")
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		res, took = filledIn(t, map[string]string{"defaults/main.yml": doubling.String(), "tasks/main.yml": "- package: {name: \"{{ d1 }}\"}\n"})
		runtime.ReadMemStats(&after)
		if !slowInstrumented() && took > 20*time.Second {
			t.Errorf("%d doubling defaults: took %v", n, took)
		}
		if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; !slowInstrumented() && mb > 2000 {
			t.Errorf("%d doubling defaults: allocated %d MB", n, mb)
		}
		if v := string(res.Files["variables.tf"]); !strings.Contains(v, "to more than the 64 MiB the converter keeps of a role's defaults") || strings.Contains(v, `variable "d1" {`) || !strings.Contains(v, fmt.Sprintf(`variable "d%d" {`, n)) {
			t.Errorf("%d doubling defaults: the last isn't kept, or the first isn't withheld for its size:\n%s", n, v)
		}
	}

	// The same shape in set_facts: each pass that writes facts' text in
	// place of their names could multiply it, so past maxDefaultBytes the
	// use stays for review (#2388: 32 took 59 s and 2.4 GB, 36 took 169 s
	// and 5.2 GB).
	// Here and below the budget is 4 MiB, and what fills in below 64 KiB
	// doesn't count across readers, so the tests run in seconds on CI.
	savedMax, savedSmall := maxDefaultBytes, smallFactBytes
	defer func() { maxDefaultBytes, smallFactBytes = savedMax, savedSmall }()
	maxDefaultBytes, smallFactBytes = 4<<20, 64<<10
	for _, n := range []int{32, 40} {
		var facts strings.Builder
		for i := n; i >= 1; i-- {
			fmt.Fprintf(&facts, "- set_fact:\n    d%d: \"", i)
			for j := i + 1; j <= n; j++ {
				fmt.Fprintf(&facts, "{{ d%d }}", j)
			}
			facts.WriteString("x\"\n")
		}
		facts.WriteString("- package: {name: \"{{ d1 }}\"}\n")
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		res, took = filledIn(t, map[string]string{"tasks/main.yml": facts.String()})
		runtime.ReadMemStats(&after)
		if !slowInstrumented() && took > 20*time.Second {
			t.Errorf("%d doubling set_facts: took %v", n, took)
		}
		if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; !slowInstrumented() && mb > 2000 {
			t.Errorf("%d doubling set_facts: allocated %d MB", n, mb)
		}
		if res.Converted != 0 || len(res.Review) != n+1 {
			t.Errorf("%d doubling set_facts: %d converted, review %d", n, res.Converted, len(res.Review))
		}
	}

	// A set_fact chain under the budget per read, read by 8 tasks and by
	// 200: each reader wrote it out again and render read all of it
	// (#2397: 28 links and 8 readers took 150 s), so what expandFacts
	// writes past smallFactBytes counts across them. Each read is 2 MB,
	// so only the first two fill in, and the rest stop within 64 KiB.
	for _, readers := range []int{8, 200} {
		if raceOn && readers > 8 {
			continue // too slow under the race detector
		}
		var facts strings.Builder
		for i := 22; i >= 1; i-- {
			fmt.Fprintf(&facts, "- set_fact:\n    d%d: \"", i)
			for j := i + 1; j <= 22; j++ {
				fmt.Fprintf(&facts, "{{ d%d }}", j)
			}
			facts.WriteString("x\"\n")
		}
		facts.WriteString(strings.Repeat("- file: {path: \"/x/{{ d1 }}\", state: directory}\n", readers))
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		res, took = filledIn(t, map[string]string{"tasks/main.yml": facts.String()})
		runtime.ReadMemStats(&after)
		if !slowInstrumented() && took > 30*time.Second {
			t.Errorf("22 set_facts, %d readers: took %v", readers, took)
		}
		if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; !slowInstrumented() && mb > 4000 {
			t.Errorf("22 set_facts, %d readers: allocated %d MB", readers, mb)
		}
		if res.Converted != 0 || len(res.Review) != 22+readers {
			t.Errorf("22 set_facts, %d readers: %d converted, review %d", readers, res.Converted, len(res.Review))
		}
	}
	maxDefaultBytes, smallFactBytes = savedMax, savedSmall

	// A default that repeats a 16 MiB one stops reading it once it's past
	// what's left of maxDefaultBytes, by {{ }} block or by + operand, not
	// once it has built all of it (#2388).
	var huge strings.Builder
	fmt.Fprintf(&huge, "base: %s\nbig: \"%s\"\nblocks: \"%s\"\nplus: \"{{ big%s }}\"\n", strings.Repeat("x", 1<<20), strings.Repeat("{{ base }}", 16), strings.Repeat("{{ big }}", 64), strings.Repeat(" + big", 63))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	res, took = filledIn(t, map[string]string{"defaults/main.yml": huge.String(), "tasks/main.yml": "- package: {name: \"{{ blocks }}\"}\n- package: {name: \"{{ plus }}\"}\n"})
	runtime.ReadMemStats(&after)
	if !slowInstrumented() && took > 20*time.Second {
		t.Errorf("a 16 MiB default repeated: took %v", took)
	}
	if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; !slowInstrumented() && mb > 1500 {
		t.Errorf("a 16 MiB default repeated: allocated %d MB", mb)
	}
	if v := string(res.Files["variables.tf"]); !strings.Contains(v, `variable "big" {`) || !strings.Contains(v, `Default "blocks" (defaults/main.yml line 3) fills in`) || !strings.Contains(v, `Default "plus" (defaults/main.yml line 4) fills in`) {
		t.Errorf("a 16 MiB default repeated: big isn't kept, or blocks and plus aren't withheld for their size")
	}

	// A chain of vars, 40 deep, read in a command line: the first link's
	// value stays out (rescan 50's c_pv).
	var chain strings.Builder
	chain.WriteString("- hosts: web\n  vars:\n    v0: \"admin:ZZSx\"\n")
	for i := 1; i <= 40; i++ {
		fmt.Fprintf(&chain, "    v%d: \"{{ v%d }}\"\n", i, i-1)
	}
	chain.WriteString("  tasks:\n    - shell: \"lftp {{ v40 }}@h\"\n")
	res, _ = filledIn(t, map[string]string{"site.yml": chain.String()})
	leaks(t, res, "ZZSx")
}

// What render writes in place of facts' names, past smallFactBytes, counts
// toward maxDefaultBytes across all the role's readers, a failed try's
// bytes included; a reader past it says why, a package's name too, and
// growth up to smallFactBytes is never stopped (#2397).
func TestFactBudget(t *testing.T) {
	defer func(b, small int) { maxDefaultBytes, smallFactBytes = b, small }(maxDefaultBytes, smallFactBytes)
	facts := "- set_fact:\n    b: \"{{ base }}-x\"\n- set_fact:\n    a: \"{{ b }}-y\"\n"
	why := "fills in, with the facts it's built from, past the 0 MiB the converter fills in from a role's facts in all"
	reasons := func(readers string) []string {
		res, _ := filledIn(t, map[string]string{"defaults/main.yml": "base: app\n", "tasks/main.yml": facts + readers})
		var out []string
		for _, r := range res.Review {
			out = append(out, r.Reason)
		}
		return out
	}
	maxDefaultBytes = 3
	for _, reader := range []string{"file: {path: \"/{{ a }}\", state: directory}", "package: {name: \"{{ a }}\"}", "service: {name: \"{{ a }}\", state: started}"} {
		if got := reasons("- " + reader + "\n"); len(got) != 1 || !strings.HasSuffix(got[0], why) {
			t.Errorf("%s: review %q", reader, got)
		}
	}
	// "/{{ a }}" grows by 7 bytes: one reader fits in 10, the second
	// doesn't.
	maxDefaultBytes, smallFactBytes = 10, 0
	read := "- file: {path: \"/{{ a }}\", state: directory}\n"
	if got := reasons(read + read); len(got) != 1 || got[0] != "path "+why {
		t.Errorf("two readers: review %q", got)
	}
	// One that needs 14 bytes fails, and uses up what's left.
	if got := reasons("- file: {path: \"/{{ a }}/{{ a }}\", state: directory}\n" + read); len(got) != 2 || got[1] != "path "+why {
		t.Errorf("a failed reader, then one that would fit: review %q", got)
	}
	// Growth up to smallFactBytes neither counts nor stops, after a
	// failed try or not.
	smallFactBytes = 7
	if got := reasons("- file: {path: \"/{{ a }}/{{ a }}\", state: directory}\n" + read + read); len(got) != 1 || got[0] != "path "+why {
		t.Errorf("small readers after a failed one: review %q", got)
	}
	// Nor does it use up what a larger one, here 14 bytes, has.
	maxDefaultBytes = 20
	if got := reasons(read + read + "- file: {path: \"/{{ a }}/{{ a }}\", state: directory}\n"); len(got) != 0 {
		t.Errorf("a larger reader after small ones: review %q", got)
	}
}

// A small fact read after one that fills in past maxDefaultBytes still
// fills in, and a 60 KB fact fills in for each of 1,500 readers, as
// before #2397's budget across readers.
func TestFactBudgetSmall(t *testing.T) {
	r := &role{facts: map[string]string{"app_dir": "/opt/applications/current/releases"}}
	for i := 1; i <= 32; i++ {
		var v strings.Builder
		for j := i + 1; j <= 32; j++ {
			fmt.Fprintf(&v, "{{ d%d }}", j)
		}
		r.facts[fmt.Sprintf("d%d", i)] = v.String() + "x"
	}
	if _, ok := r.expandFacts("/x/{{ d1 }}"); ok {
		t.Errorf("d1 fills in")
	}
	for range 2 {
		if got, ok := r.expandFacts("{{ app_dir }}"); !ok || got != "/opt/applications/current/releases" {
			t.Errorf("app_dir after d1: %q, %v", got, ok)
		}
	}
	big := strings.Repeat("x", 60000)
	res, _ := filledIn(t, map[string]string{"tasks/main.yml": "- set_fact:\n    big: \"" + big + "\"\n" + strings.Repeat("- file: {path: \"/srv/{{ big }}\", state: directory}\n", 1500)})
	if res.Converted != 1501 || len(res.Review) != 0 {
		t.Errorf("a 60 KB fact read 1,500 times: %d converted, review %d", res.Converted, len(res.Review))
	}
}

// expandFacts stops writing a pass once it's past what's left, not at
// the end of the pass, which here would be 256 MiB (#2397).
func TestExpandFactsStopsInPass(t *testing.T) {
	r := &role{facts: map[string]string{"a": strings.Repeat("{{ b }}", 4096), "b": strings.Repeat("x", 64<<10)}}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, ok := r.expandFacts("{{ a }}")
	runtime.ReadMemStats(&after)
	if ok || r.factBytes != maxDefaultBytes {
		t.Errorf("ok %v, factBytes %d", ok, r.factBytes)
	}
	if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; !slowInstrumented() && mb > 800 {
		t.Errorf("allocated %d MB", mb)
	}
}

// Once a text that names a fact past the budget fails, each later reader
// of it fails at once, at the real budget: 508 readers cost under 15 ms
// each more than 8 do, loose for a slow CI runner. Each built up to smallFactBytes again before
// failing, 0.17 s a reader, and before #2397 the whole budget (#2397).
func TestFactBudgetFlatReaders(t *testing.T) {
	if raceOn {
		t.Skip("timing under the race detector")
	}
	// top fills in to 100 MB in three passes, the last over 100,000
	// names of b.
	facts := "- set_fact:\n    b: \"" + strings.Repeat("x", 1000) + "\"\n- set_fact:\n    a: \"" + strings.Repeat("{{ b }}", 1000) + "\"\n- set_fact:\n    top: \"" + strings.Repeat("{{ a }}", 100) + "\"\n"
	readers := func(n int) time.Duration {
		res, took := filledIn(t, map[string]string{"tasks/main.yml": facts + strings.Repeat("- file: {path: \"/x/{{ top }}\", state: directory}\n", n)})
		if res.Converted != 0 || len(res.Review) != n+3 {
			t.Fatalf("%d readers: %d converted, review %d", n, res.Converted, len(res.Review))
		}
		return took
	}
	few := readers(8)
	if more := readers(508); !slowInstrumented() && more-few > 500*15*time.Millisecond {
		t.Errorf("500 more readers took %v more than 8 (%v)", more-few, few)
	}
}

// A text whose braces pair up with what a fact fills in fails on its own,
// and doesn't make a plain read of that fact fail, braces that join
// across a fact filling in to nothing included; a text that names the
// same facts in longer tags grows by less, and fails only if that's still
// past the budget (#2402).
func TestFactBudgetMemoExact(t *testing.T) {
	defer func(b, small int) { maxDefaultBytes, smallFactBytes = b, small }(maxDefaultBytes, smallFactBytes)
	maxDefaultBytes, smallFactBytes = 16, 16
	r := &role{facts: map[string]string{"a": "big", "big": strings.Repeat("x", 40)}}
	for range 2 {
		if _, ok := r.expandFacts("{{ {{ a }} }}"); ok {
			t.Errorf("{{ {{ a }} }} fills in")
		}
	}
	if got, ok := r.expandFacts("{{ a }}"); !ok || got != "big" {
		t.Errorf("{{ a }} after {{ {{ a }} }}: %q, %v", got, ok)
	}
	// The braces of {{big}{{ e }}} join into {{big}} once e fills in to
	// nothing, so the text fails on big, and a read of e alone doesn't.
	r = &role{facts: map[string]string{"e": "", "big": strings.Repeat("x", 40)}}
	for _, s := range []string{"{{ big }}", "{{big}{{ e }}}", "{{big}{{ e }}}"} {
		if _, ok := r.expandFacts(s); ok {
			t.Errorf("%s fills in", s)
		}
	}
	for s, want := range map[string]string{"{{ e }}": "", "/{{ e }}/x": "//x", "{{e}}}": "}"} {
		if got, ok := r.expandFacts(s); !ok || got != want {
			t.Errorf("%s after {{big}{{ e }}}: %q, %v", s, got, ok)
		}
	}
	// {{x}} grows by 17 bytes, {{ x }} by 15.
	r = &role{facts: map[string]string{"x": strings.Repeat("x", 22)}}
	for range 2 {
		if _, ok := r.expandFacts("{{x}}"); ok {
			t.Errorf("{{x}} fills in")
		}
	}
	if got, ok := r.expandFacts("/{{ x }}"); !ok || got != "/"+strings.Repeat("x", 22) {
		t.Errorf("{{ x }} after {{x}}: %q, %v", got, ok)
	}
}

// Readers of a fact past the budget whose tags differ only in spacing
// fail at once after the first, as identical ones do: each paid
// smallFactBytes again, about 42 ms a reader, and now 2 ms locally; the
// bound, 15 ms, is loose for a slow CI runner (#2402).
func TestFactBudgetFlatSpacedReaders(t *testing.T) {
	if raceOn {
		t.Skip("timing under the race detector")
	}
	facts := "- set_fact:\n    b: \"" + strings.Repeat("x", 1000) + "\"\n- set_fact:\n    a: \"" + strings.Repeat("{{ b }}", 1000) + "\"\n- set_fact:\n    top: \"" + strings.Repeat("{{ a }}", 100) + "\"\n"
	readers := func(n int) time.Duration {
		var tasks strings.Builder
		for i := range n {
			fmt.Fprintf(&tasks, "- file: {path: \"/x/{{%stop%s}}\", state: directory}\n", strings.Repeat(" ", i%20), strings.Repeat(" ", i/20))
		}
		res, took := filledIn(t, map[string]string{"tasks/main.yml": facts + tasks.String()})
		if res.Converted != 0 || len(res.Review) != n+3 {
			t.Fatalf("%d readers: %d converted, review %d", n, res.Converted, len(res.Review))
		}
		return took
	}
	few := readers(8)
	if more := readers(208); !slowInstrumented() && more-few > 200*15*time.Millisecond {
		t.Errorf("200 more readers took %v more than 8 (%v)", more-few, few)
	}
}

// The memo counts only the text's own tags as paid, written over in the
// first pass: a fact's tags written over in a later pass are the same for
// every text naming it. {{a}} fails in the second pass by 5 bytes, and
// {{     a     }}, 10 bytes longer, fits; an identical {{a}} fails by
// memo (#2402).
func TestFactBudgetMemoPaid(t *testing.T) {
	defer func(b, small int) { maxDefaultBytes, smallFactBytes = b, small }(maxDefaultBytes, smallFactBytes)
	// {{a}} grows by 23 bytes in the first pass, then 93 for each b: 395.
	maxDefaultBytes, smallFactBytes = 390, 390
	r := &role{facts: map[string]string{"a": strings.Repeat("{{ b }}", 4), "b": strings.Repeat("x", 100)}}
	if _, ok := r.expandFacts("{{a}}"); ok {
		t.Errorf("{{a}} fills in")
	}
	if got := r.factFailed["a\x00"]; got <= len("{{a}}") {
		t.Errorf("an identical {{a}} misses the memo: %d", got)
	}
	if got, ok := r.expandFacts("{{     a     }}"); !ok || got != strings.Repeat("x", 400) {
		t.Errorf("{{     a     }} after {{a}}: %d bytes, %v", len(got), ok)
	}
}

// Readers of a fact past the budget that differ in a filter's block fail
// at once after the first, as identical ones do: the filter's {{ }} holds
// no fact's tag, so it can't pair with what one fills in (#2402).
func TestFactBudgetFlatFilterReaders(t *testing.T) {
	if raceOn {
		t.Skip("timing under the race detector")
	}
	facts := "- set_fact:\n    b: \"" + strings.Repeat("x", 1000) + "\"\n- set_fact:\n    a: \"" + strings.Repeat("{{ b }}", 1000) + "\"\n- set_fact:\n    top: \"" + strings.Repeat("{{ a }}", 100) + "\"\n"
	readers := func(n int) time.Duration {
		var tasks strings.Builder
		for i := range n {
			fmt.Fprintf(&tasks, "- file: {path: \"/x/{{ top }}/{{ svc | lower }}/site%d\", state: directory}\n", i)
		}
		res, took := filledIn(t, map[string]string{"tasks/main.yml": facts + tasks.String()})
		if res.Converted != 0 || len(res.Review) != n+3 {
			t.Fatalf("%d readers: %d converted, review %d", n, res.Converted, len(res.Review))
		}
		return took
	}
	few := readers(8)
	if more := readers(508); !slowInstrumented() && more-few > 500*15*time.Millisecond {
		t.Errorf("500 more readers took %v more than 8 (%v)", more-few, few)
	}
}
