// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestSubdictMatchesSalt checks subdictMatch against Salt's own
// subdict_match on every target of subdict.salt.json, written by
// salt.gen.py subdict: the same answer, or unknown only where the
// converter can't print a value as Python does.
func TestSubdictMatchesSalt(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "subdict.salt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Data  json.RawMessage `json:"data"`
		Cases [][4]any        `json:"cases"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	data, err := pyJSON(bytes.NewReader(raw.Data))
	if err != nil {
		t.Fatal(err)
	}
	var unsure []string
	for _, c := range raw.Cases {
		tgt, delim, mode, want := c[0].(string), c[1].(string), c[2].(string), c[3].(bool)
		got, why := subdictMatch(data[0], tgt, delim, mode[0])
		switch {
		case got == unknown:
			unsure = append(unsure, mode+" "+tgt)
			if why == "" {
				t.Errorf("%s %q (%q): unknown without a reason", mode, tgt, delim)
			}
		case got != of(want):
			t.Errorf("%s %q (%q): %d, Salt %v", mode, tgt, delim, got, want)
		}
	}
	wantUnsure := []string{
		// A decimal, or text other than ASCII, Python prints and lower-cases.
		"exact *:East-1", "exact *:ann", "glob *:East-1", "glob *:ann", "pcre *:East-1", "pcre *:ann",
		"exact load:0*", "exact load:0.5", "exact load:x", "glob load:0*", "glob load:0.5", "glob load:x",
		"pcre load:0*", "pcre load:0.5", "pcre load:x", "exact uni:*", "exact uni:ünï", "glob uni:*",
		"glob uni:ünï", "pcre uni:*", "pcre uni:ünï",
		"exact meta|dc:name|east-1", "exact meta|dc:name|east-1", "glob meta|dc:name|east-1",
		"glob meta|dc:name|east-1", "pcre meta|dc:name|east-1",
		// A regular expression against str() of a list or mapping.
		"pcre nested:list:in", "pcre nested:list:x", "pcre users:2:name:x", "pcre users:ann", "pcre users:x",
		// A pattern Go's regexp may read differently, or can't compile.
		"pcre nothing:*", "pcre os:", "pcre os:(", "pcre os:*", `pcre os:\Debian`, "pcre osmajorrelease:1*",
		"pcre roles:w*",
		// An index Python's int() reads with an _ in it.
		"exact roles:0_0:web", "glob roles:0_0:web", "pcre roles:0_0:web",
	}
	slices.Sort(unsure)
	slices.Sort(wantUnsure)
	if !slices.Equal(unsure, wantUnsure) {
		t.Errorf("unknown on\n%q\nwant\n%q", unsure, wantUnsure)
	}
}

func TestReadGrains(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "grains.json")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// salt --out=json prints one object a minion; --static, one in all.
	for _, s := range []string{
		"{\"web1\": {\"os\": \"Debian\", \"n\": 4}}\n{\"db1\": \"Minion did not return. [No response]\"}\n",
		`{"web1": {"os": "Debian", "n": 4}, "db1": "Minion did not return. [No response]"}`,
	} {
		g, err := readGrains(write(s))
		if err != nil {
			t.Fatal(err)
		}
		if w := g["web1"]; w["os"] != "Debian" || w["n"] != int64(4) {
			t.Errorf("web1: %v", w)
		}
		if d, ok := g["db1"]; !ok || d != nil {
			t.Errorf("db1: %v %v, want no grains", d, ok)
		}
	}
	for s, want := range map[string]string{
		`{"web1": {}} {"web1": {}}`: "names web1 twice",
		`[1]`:                       "isn't the JSON",
		`{"web1": {}`:               "isn't the JSON",
	} {
		if _, err := readGrains(write(s)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", s, err, want)
		}
	}
}

// parseWord gives what salt.utils.minions.parse_target gives, as Python's
// re reads TARGET_REX: the delimiter form first, for G, P, I and J only.
func TestParseWord(t *testing.T) {
	for w, want := range map[string][3]string{
		"G@@os@Debian":     {"G", "@", "os@Debian"},
		"I@@db@password@x": {"I", "@", "db@password@x"},
		"G@os:Debian":      {"G", ":", "os:Debian"},
		"G|@os|Debian":     {"G", "|", "os|Debian"},
		"G@@":              {"G", ":", "@"},
		"G@@x":             {"G", "@", "x"},
		"G@@@a":            {"G", "@", "@a"},
		"L@@a":             {"L", ":", "@a"},
		"Gé@x":             {"G", "é", "x"},
		"G@é@x":            {"G", ":", "é@x"},
		"G@":               {"", ":", "G@"},
		"web*":             {"", ":", "web*"},
	} {
		e, d, p := parseWord(w)
		got := [3]string{"", d, p}
		if e != 0 {
			got[0] = string(e)
		}
		if got != want {
			t.Errorf("%q: %q, want %q", w, got, want)
		}
	}
}

// A target with many delimiters, on grains nested as deep, is matched in
// time: each mapping and the rest of the target are tried once.
func TestSubdictDeep(t *testing.T) {
	var g any = map[string]any{"z": "q"}
	for range 40 {
		g = map[string]any{"a": g}
	}
	start := time.Now()
	if r, why := subdictMatch(g, strings.Repeat("a:", 40)+"nomatch", ":", 'g'); r != no {
		t.Errorf("%d %s, want no", r, why)
	}
	if r, _ := subdictMatch(g, strings.Repeat("a:", 40)+"z:q", ":", 'g'); r != yes {
		t.Errorf("%d, want yes", r)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}

// A state ID SecretValue matches is hidden whole, even where the match stops
// before the secret, as a name's does at Bearer.
func TestHideWhole(t *testing.T) {
	for _, id := range []string{`curl -H "X-Auth-Token: Bearer hunter2hunter2" https://example.com`, "x?token=Bearer hunter2hunter2", "$6$salt$hunter2digest"} {
		if got := hide(id); got != "…" {
			t.Errorf("%q: %q", id, got)
		}
	}
	if got := hide("echo hi"); got != "echo hi" {
		t.Errorf("echo hi: %q", got)
	}
}

func TestShowTarget(t *testing.T) {
	for _, c := range [][3]string{
		{"pillar", "db:password:s3cr*", "db:password:…"},
		{"pillar_exact", "token:abc", "token:…"},
		{"pillar", "app:tier:front", "app:tier:front"},
		{"compound", "I@db:password:s3cr* and web*", "I@db:password:… and web*"},
		{"compound", "J|@db|api_key|x.*", "J|@db|api_key|…"},
		{"compound", "I@url:https://u:hunter2@example.com", "I@…"},
		{"compound", "G@password:x", "G@password:x"},
		{"grain", "password:x", "password:x"},
		// Salt's TARGET_REX takes the delimiter form first, so @ can be one.
		{"compound", "G@@os@Debian", "G@@os@Debian"},
		{"compound", "I@@a@b", "I@@a@b"},
		{"compound", "I@@db@password@x", "I@@db@password@…"},
		{"compound", "web* or I@@token@abc", "web* or I@@token@…"},
		// Salt reads a word with a parenthesis glued on as a glob, but the
		// pattern may still be the secret.
		{"compound", "(I@db:password:x)", "(I@db:password:…)"},
		{"compound", "web* and ((J|@db|api_key|x.*))", "web* and ((J|@db|api_key|…))"},
	} {
		if got := showTarget(c[1], c[0]); got != c[2] {
			t.Errorf("%s %q: %q, want %q", c[0], c[1], got, c[2])
		}
	}
}
