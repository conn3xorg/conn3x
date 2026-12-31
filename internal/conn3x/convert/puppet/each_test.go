// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// Each class of testdata/each converts to steps that leave the files
// OpenVox left, in the order it evaluated them, on Debian as web1, with
// its facts and without: an each's lambda runs once for each item, in
// order, with the item, its index, or a hash's key and value, in a scope
// of its own. Or it stays for review, as the each walks a value the
// converter can't settle, or the converter refuses it, as OpenVox did.
func TestEachMatchesOpenVox(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "each.openvox.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recs map[string]defaultsRecord
	if err := json.Unmarshal(b, &recs); err != nil {
		t.Fatal(err)
	}
	if len(recs) != 50 {
		t.Fatalf("OpenVox applied %d classes and nodes", len(recs))
	}
	debian := factsRecords(t)["facts-debian"]
	host := debian.host(t)
	facts := writeFacts(t, map[string]any{"web1": map[string]any{"os": debian.OS}})
	// What stays for review, by a word of why, with -facts and without.
	review := map[string]string{
		// Puppet fails on a variable no scope sets; the converter can't
		// tell one site.pp sets from one that isn't set.
		"each::leak":          "reads $y, which isn't set in each::leak",
		"each::default_param": "passes a lambda, which the reader doesn't take",
		"each::per_node":      "in an each on line 3 over a value that is looked up in Hiera",
		"each::secret":        "holds a secret, which isn't shown",
		"each::secret_list":   "holds a secret, which isn't shown",
		"each::secret_hash":   "holds a secret, which isn't shown",
		"each::secret_param":  "holds a secret, which isn't shown",
		"each::hiera_hash":    "is a hash from Hiera or facts, whose order the converter doesn't keep",
		"each::hash_after":    "after another statement, which Puppet refuses as a syntax error",
	}
	unsettled := map[string]string{"each::fact": "in an each on line 3 over a value that reads $facts"}
	repo := filepath.Join("testdata", "each")
	for _, run := range slices.Sorted(maps.Keys(recs)) {
		w := recs[run]
		class, node, _ := strings.Cut(run, " ")
		if node != "web1" {
			continue // per_node on db1, which is for review
		}
		if !w.OK {
			if class == "each::leak" || class == "each::hash_after" {
				res, err := ConvertClass(repo, class)
				if err != nil || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, review[class]) {
					t.Errorf("%s: %v, review %v, where OpenVox refused it with %q", class, err, res.Review, w.Error)
				}
				continue
			}
			c, err := compileClass(repo, class, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			c.root.Close()
			if !strings.Contains(c.failed, "which Puppet refuses") {
				t.Errorf("%s: took it, where OpenVox refused it with %q", class, w.Error)
			}
			continue
		}
		for _, withFacts := range []bool{false, true} {
			res, err := ConvertClass(repo, class)
			why := unsettled[class]
			if why == "" {
				why = review[class]
			}
			if withFacts {
				res, err = ConvertClassFacts(repo, class, facts)
				why = review[class]
				if class == "each::per_node" {
					why = "" // web1's own Hiera settles it
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if bytesShown(res, "hunter2each") || bytesShown(res, "zz-each") {
				t.Errorf("%s, -facts %v: shows the item that holds a secret:\n%s", class, withFacts, res.HCL)
			}
			if why != "" {
				if !slices.ContainsFunc(res.Review, func(is convert.Issue) bool { return strings.Contains(is.Reason, why) }) {
					t.Errorf("%s, -facts %v: review %v, want one that says %q", class, withFacts, res.Review, why)
				}
				continue
			}
			if len(res.Review) > 0 {
				t.Errorf("%s, -facts %v: review %v", class, withFacts, res.Review)
				continue
			}
			got := fileSteps(t, res.HCL, host)
			if !maps.Equal(got, w.Files) {
				t.Errorf("%s, -facts %v: steps leave %+v, OpenVox left %+v", class, withFacts, got, w.Files)
			}
			if order := steps(t, res.HCL, host); !slices.Equal(order, w.Order) {
				t.Errorf("%s, -facts %v: steps %v, OpenVox evaluated %v", class, withFacts, order, w.Order)
			}
		}
	}
}

// bytesShown is whether s is anywhere in what the converter wrote.
func bytesShown(res convert.Result, s string) bool {
	all := string(res.HCL)
	for _, f := range res.Files {
		all += string(f)
	}
	for _, is := range append(append([]convert.Issue(nil), res.Review...), res.Notes...) {
		all += is.Task + is.Reason
	}
	return strings.Contains(all, s)
}

// What the converter can't settle about an each leaves what it declares
// for review, and a secret an item holds is never shown.
func TestEachCases(t *testing.T) {
	for _, c := range []struct {
		name, pp, want string
	}{
		{"a type with a size", "class a {\n  ['x'].each |String[1] $p| { package { $p: } }\n  package { 'y': }\n}\n",
			"step package_y\nreview Package[?] modules/a/manifests/init.pp:2 has a title that reads $p, which is in an each on line 2 whose $p has a data type the converter doesn't check, such as one with a size, so the converter can't say what it declares\n"},
		{"resource defaults in the lambda", "class a {\n  ['x'].each |$p| {\n    Package { ensure => latest }\n    package { 'z': }\n  }\n  package { 'y': }\n}\n",
			"review Package[z] modules/a/manifests/init.pp:4 is in an each on line 2 that sets resource defaults, which the converter doesn't follow in a lambda\nreview Package[y] modules/a/manifests/init.pp:6 takes ensure from the resource defaults for Package at modules/a/manifests/init.pp line 3, which are in an each on line 2 that sets resource defaults, which the converter doesn't follow in a lambda\n"},
		{"text", "class a {\n  'x'.each |$p| { package { 'z': } }\n}\n",
			"review Package[z] modules/a/manifests/init.pp:2 is in an each on line 2 over a value that isn't a list or a hash, which the converter doesn't walk\n"},
		// No host is sure to run it, so its resources get no when.
		{"unsettled in a branch on a fact", "class a {\n  if $facts['os']['family'] == 'Debian' {\n    $l.each |$p| { package { 'z': } }\n    package { 'y': }\n  }\n}\n",
			"step package_y\nreview Package[z] modules/a/manifests/init.pp:3 is in an each on line 3 over a value that reads $l, which isn't set in a; it may be a fact or set in site.pp, which convert puppet -class doesn't read\n"},
		{"in a defined type", "class a {\n  a::d { 'i': l => ['p', 'q'] }\n}\n", "step package_i_p\nstep package_i_q\n"},
		{"a hash's secret value", "class a {\n  { 'password' => 'zz-each-secret' }.each |$k, $v| { file { '/a': content => $v } }\n}\n",
			"review File[/a] modules/a/manifests/init.pp:2 sets content to a value that holds a secret, which isn't shown\n"},
		{"a hash's secret value in a pair", "class a {\n  { 'password' => 'zz-each-secret' }.each |$p| { file { '/a': content => $p[1] } }\n}\n",
			"review File[/a] modules/a/manifests/init.pp:2 sets content to a value that holds a secret, which isn't shown\n"},
		// Which variables an ERB template sees from a lambda isn't recorded.
		{"a template in a lambda", "class a {\n  ['x'].each |$p| { file { '/a': content => template('a/t.erb') } }\n}\n",
			"review File[/a] modules/a/manifests/init.pp:2 sets content to a value that renders a template in an each, where the converter doesn't say which variables it sees\n"},
		{"a secret title", "class a {\n  ['zz-each-secret'].each |$password| { file { \"/${password}\": content => 'x' } }\n}\n",
			"review File[(a title that holds a secret)] modules/a/manifests/init.pp:2 has a title that holds a secret, which isn't shown\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"a/manifests/init.pp": c.pp,
				"a/manifests/d.pp":  "define a::d (Array $l) {\n  $l.each |$x| { package { \"${title}-${x}\": } }\n}\n",
				"a/templates/t.erb": "<%= @p %>\n"}
			got := summary(t, files)
			res, err := convertFiles(t, files)
			if err != nil {
				t.Fatal(err)
			}
			if bytesShown(res, "zz-each-secret") {
				t.Errorf("shows the secret:\n%s\n%v", res.HCL, res.Review)
			}
			if got != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
		})
	}
}

// Lambdas nested over long lists stop quickly: past maxEachWork by
// statements, by the values a body builds, which leaves the each for
// review, or by an each inside them the converter can't settle, which
// leaves a resource for review each time it runs, until maxResources.
func TestEachBounded(t *testing.T) {
	list := func(n int, item string) string {
		items := make([]string, n)
		for i := range items {
			items[i] = item
			if item == "" {
				items[i] = "'i" + strconv.Itoa(i) + "'"
			}
		}
		return "[" + strings.Join(items, ", ") + "]"
	}
	l := list(1100, "")
	for name, c := range map[string]struct{ body, want string }{
		"statements": {"$l.each |$x| {\n    $l.each |$y| {\n      $l.each |$z| { $w = 1 }\n    }\n  }", "lambdas that take more work than the converter follows"},
		"values":     {"$l.each |$x| {\n    $c = " + list(4000, "1") + "\n    $l.each |$y| { file { \"/srv/${x}${y}\": } }\n  }", "whose lambdas take more work than the converter follows"},
		"unsettled":  {"$l.each |$x| {\n    $l.each |$y| {\n      $nope.each |$z| { file { \"/srv/${x}${y}${z}\": } }\n    }\n  }", "declares more than 20000 resources"},
	} {
		start := time.Now()
		res, err := convertFiles(t, map[string]string{"a/manifests/init.pp": "class a {\n  $l = " + l + "\n  " + c.body + "\n  package { 'p': }\n}\n"})
		if err != nil || len(res.Review) == 0 || !strings.Contains(res.Review[0].Reason, c.want) {
			t.Errorf("%s: %v, %d for review: %v", name, err, len(res.Review), res.Review[:min(len(res.Review), 1)])
		}
		if d := time.Since(start); !slowInstrumented() && d > 10*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
	}
}

// What a lambda's body evaluates is charged as it runs: a template it
// renders, the list an in walks and the text a case compares, so none
// runs on for minutes.
func TestEachEvalBounded(t *testing.T) {
	list := func(n int, p string) string {
		items := make([]string, n)
		for i := range items {
			items[i] = "'" + p + strconv.Itoa(i) + "'"
		}
		return "[" + strings.Join(items, ", ") + "]"
	}
	for name, c := range map[string]struct{ pp, tmpl string }{
		"template": {"class a {\n  $l = " + list(1100, "i") + "\n  $m = " + list(450, "j") + "\n  $l.each |$x| {\n    $m.each |$y| {\n      $c = epp('a/big.epp')\n    }\n  }\n}\n",
			strings.Repeat("x", 110_000)},
		"template, one level":    {"class a {\n  $l = " + list(45_000, "i") + "\n  $l.each |$x| { $c = epp('a/big.epp') }\n}\n", strings.Repeat("x", 110_000)},
		"case":                   {"class a {\n  $t = '" + strings.Repeat("t", 500_000) + "'\n  $m = " + list(550, "i") + "\n  $m.each |$x| {\n    $m.each |$y| {\n      case $t { 'a': { $q = 1 } default: { } }\n    }\n  }\n}\n", "x"},
		"long strings in a list": {"class a {\n  $a = ['" + strings.Repeat("s", 490_000) + "z']\n  $b = ['" + strings.Repeat("s", 490_000) + "y']\n  $m = " + list(500, "i") + "\n  $m.each |$x| {\n    $m.each |$y| {\n      if $a == $b { $q = 1 }\n    }\n  }\n}\n", "x"},
		"in":                     {"class a {\n  $big = " + list(45_000, "z") + "\n  $m = " + list(550, "i") + "\n  $m.each |$x| {\n    $m.each |$y| {\n      if $x in $big { $q = 1 }\n    }\n  }\n}\n", "x"},
	} {
		start := time.Now()
		res, err := convertFiles(t, map[string]string{"a/manifests/init.pp": c.pp, "a/templates/big.epp": c.tmpl})
		if err != nil || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "lambdas that take more work than the converter follows") {
			t.Errorf("%s: %v, %d for review: %v", name, err, len(res.Review), res.Review[:min(len(res.Review), 1)])
		}
		if d := time.Since(start); !slowInstrumented() && d > 10*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
	}
}

// Review resources count toward maxResources, as declared ones do.
func TestEachReviewBounded(t *testing.T) {
	start := time.Now()
	res, err := convertFiles(t, map[string]string{"a/manifests/init.pp": "class a {\n  $l = [" + strings.Repeat("'i', ", 30_000) + "'i']\n  $l.each |$x| { $nope.each |$z| { file { \"/srv/${z}\": } } }\n}\n"})
	if err != nil || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "declares more than 20000 resources") {
		t.Errorf("%v, %d for review: %v", err, len(res.Review), res.Review[:min(len(res.Review), 1)])
	}
	if d := time.Since(start); !slowInstrumented() && d > 10*time.Second {
		t.Errorf("took %v", d)
	}
}
