// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/tryfunc"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/opentofu/opentofu/internal/conn3x/hostdata"
	"github.com/opentofu/opentofu/internal/lang/funcs"
)

const pillarFixtures = "testdata/pillar"

// writeFiles writes a result's files under a new directory, as -out does.
func writeFiles(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for p, b := range files {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// hostdataFunc is provider::conn3x::hostdata, read with the package the
// provider reads it with.
var hostdataFunc = function.New(&function.Spec{
	Params: []function.Parameter{{Name: "dir", Type: cty.String}, {Name: "vars", Type: cty.DynamicPseudoType}},
	Type:   function.StaticReturnType(cty.DynamicPseudoType),
	Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
		res, err := hostdata.Load(args[0].AsString(), map[string][]string{"host": {args[1].GetAttr("host").AsString()}})
		if err != nil {
			return cty.NilVal, err
		}
		return cty.ObjectVal(map[string]cty.Value{"values": cty.ObjectVal(res.Values)}), nil
	},
})

// TestPillarMatchesSalt checks, for each minion of pillar/roster, that the
// host data the converter writes is the pillar Salt's own compile_pillar
// gives it, but for the keys that look like secrets, which are never
// written; and that each step and template reads from it what Salt renders
// for that minion. pillar.salt.json is written by salt.gen.py pillar.
func TestPillarMatchesSalt(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "pillar.salt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]struct {
		Pillar  map[string]any    `json:"pillar"`
		Names   map[string]string `json:"names"`
		AppConf string            `json:"app.conf"`
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	res, err := ConvertTop(filepath.Join(pillarFixtures, "states"), filepath.Join(pillarFixtures, "roster"), filepath.Join(pillarFixtures, "pillar"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) > 0 || res.Converted != 4 {
		t.Fatalf("converted %d, review %v", res.Converted, res.Review)
	}
	// The secrets are in no file the converter writes, nor in a note.
	for p, b := range res.Files {
		for _, s := range []string{"hunter2", "tok-db1", "db_password", "api_token"} {
			if strings.Contains(string(b), s) {
				t.Errorf("%s holds %s", p, s)
			}
		}
	}
	for _, n := range res.Notes {
		if strings.Contains(n.Reason, "hunter2") || strings.Contains(n.Reason, "tok-db1") {
			t.Errorf("a note shows a secret: %s", n.Reason)
		}
	}
	dir := writeFiles(t, res.Files)
	f, diags := hclsyntax.ParseConfig(res.HCL, "pillar.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	tmpl := funcs.MakeTemplateFileFunc(dir, func() map[string]function.Function { return nil })
	if len(want) != 4 {
		t.Fatalf("Salt compiled %d minions' pillar", len(want))
	}
	for id, w := range want {
		// Salt's pillar without the keys that look like secrets.
		secret := map[string][]string{"web1": {"app", "db_password"}, "db1": {"db", "api_token"}}[id]
		if secret != nil {
			delete(w.Pillar[secret[0]].(map[string]any), secret[1])
		}
		got, err := hostdata.Load(filepath.Join(dir, pillarDir), map[string][]string{"host": {id}})
		if err != nil {
			t.Fatal(err)
		}
		js, err := ctyjson.Marshal(cty.ObjectVal(got.Values), cty.ObjectVal(got.Values).Type())
		if err != nil {
			t.Fatal(err)
		}
		var gotPillar map[string]any
		if err := json.Unmarshal(js, &gotPillar); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(gotPillar, w.Pillar) {
			t.Errorf("%s: host data\n%s\nSalt's pillar\n%v", id, js, w.Pillar)
		}

		ctx := &hcl.EvalContext{
			Variables: map[string]cty.Value{
				"each": cty.ObjectVal(map[string]cty.Value{"key": cty.StringVal(id)}),
				"path": cty.ObjectVal(map[string]cty.Value{"module": cty.StringVal(dir)}),
			},
			Functions: map[string]function.Function{"provider::conn3x::hostdata": hostdataFunc, "try": tryfunc.TryFunc},
		}
		val := func(e hcl.Expression) cty.Value {
			v, diags := e.Value(ctx)
			if diags.HasErrors() {
				t.Fatalf("%s: %s", id, diags)
			}
			return v
		}
		steps := 0
		for _, c := range f.Body.(*hclsyntax.Body).Blocks {
			for _, st := range c.Body.Blocks {
				if st.Type != "step" {
					continue
				}
				steps++
				blk := st.Body.Blocks[0]
				name := ""
				switch blk.Type {
				case "template":
					name = val(blk.Body.Attributes["destination"].Expr).AsString()
					out, err := tmpl.Call([]cty.Value{val(blk.Body.Attributes["source"].Expr), val(blk.Body.Attributes["vars"].Expr)})
					if err != nil {
						t.Fatalf("%s: %s", id, err)
					}
					if out.AsString() != w.AppConf {
						t.Errorf("%s: the template renders\n%q\nSalt rendered\n%q", id, out.AsString(), w.AppConf)
					}
				default:
					name = val(blk.Body.Attributes["name"].Expr).AsString()
				}
				if name != w.Names[st.Labels[0]] {
					t.Errorf("%s: step %s's name is %q, Salt's %q", id, st.Labels[0], name, w.Names[st.Labels[0]])
				}
			}
		}
		if steps != len(w.Names) {
			t.Errorf("%s: %d steps, Salt %d states", id, steps, len(w.Names))
		}
	}
}

// What the converter can't show is the pillar Salt compiles, or a print
// Salt renders the same, stays for review, with the reason, and never with
// a pillar value in it.
func TestPillarReview(t *testing.T) {
	roster := "web1: 10.0.0.1\nweb2: 10.0.0.2\n"
	for name, c := range map[string]struct {
		sls, ptop string
		pillar    map[string]string
		want      string // a review reason
		note      string // a note
	}{
		"pillar jinja": {
			sls:    "x:\n  pkg.installed:\n    - name: {{ pillar['p'] }}\n",
			pillar: map[string]string{"a.sls": "{% set x = 1 %}\np: vim\n"},
			want:   "prints pillar ({{ pillar['p'] }}), and minion web1's pillar isn't converted (see the top of the file), so none of its states are converted",
			note:   "has a pillar the converter can't compile, as the pillar SLS a has Jinja, which the converter doesn't render in pillar yet; pillar/hosts/web1.yaml isn't written",
		},
		"pillar jinja file": {
			pillar: map[string]string{"a.sls": "{% set x = 1 %}\np: vim\n"},
			want:   "has Jinja, which the converter doesn't render in pillar yet",
		},
		"relative include": {
			pillar: map[string]string{"a.sls": "include:\n  - .b\n"},
			want:   "includes .b relative to itself",
		},
		"include with defaults": {
			pillar: map[string]string{"a.sls": "include:\n  - b:\n      defaults: {x: 1}\n"},
			want:   "with defaults or key",
		},
		"yes": {
			pillar: map[string]string{"a.sls": "p: yes\n"},
			want:   "has a value Salt's YAML may read differently (line 1); quote it if it's text under p",
		},
		"grain target": {
			ptop: "base:\n  'G@os:Debian':\n    - a\n",
			want: "targets by grain, which the roster doesn't hold",
			note: "has a pillar the converter can't compile, as the pillar target G@os:Debian (line 2 of the pillar top file) targets by grain",
		},
		"secret": {
			sls:    "x:\n  pkg.installed:\n    - name: {{ salt['pillar.get']('db:password') }}\n",
			pillar: map[string]string{"a.sls": "db:\n  password: s3cr3t\n"},
			want:   "prints pillar ({{ salt['pillar.get']('db:password') }}), a key that looks like a secret",
			note:   "has the pillar key db:password, which looks like a secret, so it's left out of pillar/hosts/web1.yaml",
		},
		"missing": {
			sls:    "x:\n  pkg.installed:\n    - name: {{ pillar['q'] }}\n",
			pillar: map[string]string{"a.sls": "p: vim\n"},
			want:   "prints pillar ({{ pillar['q'] }}), which minion web1's pillar doesn't set, so Salt fails to render it there",
		},
		"not text": {
			sls:    "x:\n  pkg.installed:\n    - name: {{ pillar['p'] }}\n",
			pillar: map[string]string{"a.sls": "p: 8080\n"},
			want:   "prints pillar ({{ pillar['p'] }}), which isn't text on minion web1, and Jinja prints that the Python way",
		},
		"get none": {
			sls:    "x:\n  pkg.installed:\n    - name: {{ pillar.get('q') }}\n",
			pillar: map[string]string{"a.sls": "p: vim\n"},
			want:   "prints pillar ({{ pillar.get('q') }}), which isn't text on minion web1",
		},
		"read back": {
			sls:    "x:\n  pkg.installed:\n    - name: {{ pillar['p'] }}\n",
			pillar: map[string]string{"a.sls": "p: 'a: b'\n"},
			want:   "prints pillar ({{ pillar['p'] }}), whose value on minion web1 Salt wouldn't read back as the same text there",
		},
		"retyped": {
			sls:    "x:\n  pkg.installed:\n    - name: {{ pillar['p'] }}\n",
			pillar: map[string]string{"a.sls": "p: '0755'\n"},
			want:   "prints pillar ({{ pillar['p'] }}), whose value on minion web1 Salt wouldn't read back as the same text there",
		},
		"quoted read back": {
			sls:    "x:\n  pkg.installed:\n    - name: \"{{ pillar['p'] }}\"\n",
			pillar: map[string]string{"a.sls": "p: 'say \"hi\"'\n"},
			want:   "whose value on minion web1 Salt wouldn't read back as the same text there",
		},
		"inside text": {
			sls:    "x:\n  pkg.installed:\n    - name: vim-{{ pillar['p'] }}\n",
			pillar: map[string]string{"a.sls": "p: vim\n"},
			want:   "prints pillar inside other text (vim-{{ pillar['p'] }}, line 3)",
		},
		"as an ID": {
			sls:    "{{ pillar['p'] }}:\n  pkg.installed: []\n",
			pillar: map[string]string{"a.sls": "p: vim\n"},
			want:   "prints {{ pillar['p'] }} as an ID or argument name (line 1)",
		},
		"needs the value": {
			sls:    "/etc/x:\n  file.managed:\n    - contents: {{ pillar['p'] }}\n",
			pillar: map[string]string{"a.sls": "p: vim\n"},
			want:   "prints pillar ({{ pillar['p'] }}) where the converter needs the value itself, not a host data reference",
		},
		"other print": {
			sls:    "x:\n  pkg.installed:\n    - name: {{ pillar.p }}\n",
			pillar: map[string]string{"a.sls": "p: vim\n"},
			want:   "uses Jinja other than {% if %} on a grain around whole states: {{ pillar.p }} (line 3)",
		},
		"list": {
			sls:    "x:\n  pkg.installed:\n    - name: {{ salt['pillar.get']('l:0') }}\n",
			pillar: map[string]string{"a.sls": "l:\n  - vim\n"},
			want:   "which walks into a list",
		},
	} {
		t.Run(name, func(t *testing.T) {
			sls := c.sls
			if sls == "" {
				sls = "x:\n  pkg.installed: []\n"
			}
			dir := writeTree(t, map[string]string{"top.sls": "base:\n  '*':\n    - s\n", "s.sls": sls, "roster": roster})
			pdir := filepath.Join(dir, "p")
			if err := os.Mkdir(pdir, 0o755); err != nil {
				t.Fatal(err)
			}
			ptop := c.ptop
			if ptop == "" {
				ptop = "base:\n  '*':\n    - a\n"
			}
			files := map[string]string{"top.sls": ptop, "a.sls": "", "b.sls": "x: 1\n"}
			for k, v := range c.pillar {
				files[k] = v
			}
			for k, v := range files {
				if err := os.WriteFile(filepath.Join(pdir, k), []byte(v), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := ConvertTop(dir, filepath.Join(dir, "roster"), pdir)
			if err != nil {
				t.Fatal(err)
			}
			var review, notes []string
			for _, i := range res.Review {
				review = append(review, i.Reason)
			}
			for _, i := range res.Notes {
				notes = append(notes, i.Reason)
			}
			all := strings.Join(append(review, notes...), "\n") + string(res.HCL)
			for _, s := range []string{"s3cr3t", "a: b", "8080", maskPrefix} {
				if strings.Contains(all, s) {
					t.Errorf("the output shows %q:\n%s", s, all)
				}
			}
			if !strings.Contains(strings.Join(review, "\n"), c.want) {
				t.Errorf("review %q, want %q", review, c.want)
			}
			if !strings.Contains(strings.Join(notes, "\n"), c.note) {
				t.Errorf("notes %q, want %q", notes, c.note)
			}
		})
	}
}

// Without -pillar, a pillar print leaves the file for review, and -pillar
// needs -roster.
func TestPillarWithout(t *testing.T) {
	dir := writeTree(t, map[string]string{"top.sls": "base:\n  '*':\n    - s\n", "s.sls": "x:\n  pkg.installed:\n    - name: {{ pillar['p'] }}\n", "roster": "web1: 10.0.0.1\n"})
	res, err := Convert(dir, "s")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "prints pillar ({{ pillar['p'] }}), which converts only from top.sls with -roster and -pillar") {
		t.Errorf("review %v", res.Review)
	}
	if _, err := ConvertTop(dir, "", dir); err == nil || !strings.Contains(err.Error(), "-pillar needs -roster") {
		t.Errorf("err %v", err)
	}
	if _, err := ConvertTop(dir, filepath.Join(dir, "roster"), t.TempDir()); err == nil || !strings.Contains(err.Error(), "no top.sls in the pillar directory") {
		t.Errorf("err %v", err)
	}
}

func TestSecretish(t *testing.T) {
	for name, want := range map[string]bool{
		"password": true, "db_password": true, "ssh_key": true, "apiKey": true, "key": true, "keys": true,
		"private_key": true, "auth-token": true, "pass": true, "user_pass": true, "secrets": true,
		"monkey": false, "keyboard": false, "base_set": false, "compass": false, "name": false, "turkey_count": false,
	} {
		if secretish.MatchString(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}
