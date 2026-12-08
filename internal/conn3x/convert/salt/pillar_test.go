// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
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
			want: "targets by grain, which converts only with -grains",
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
		"APIKey": true, "SSHKey": true, "apikey": true, "APIKEY": true, "privkey": true, "hostkey": true, "authkey": true,
		"sshkey": true, "dbpass": true, "rootpw": true, "db_pw": true, "pw": true, "keyfile": true, "keypair": true,
		"passwort": true, "pswd": true, "auth": true, "basic_auth": true, "cert": true, "tls_certs": true, "pem": true,
		"dsn": true, "jwt": true, "bearer": true, "cookie": true, "session_id": true, "hash": true, "password_hashes": true,
		"otp": true, "priv": true, "pass word": true, "ｐassword": true, "mysql_root_pwd": true, "htpasswd": true,
		"monkey": false, "keyboard": false, "turkey": false, "Turkey": false, "base_set": false, "compass": false,
		"name": false, "turkey_count": false, "path": false, "hostname": false, "port": false, "author": false,
		"bypass": false, "monkeys": false, "certbot": false, "privileges": false, "user": false, "salt": false,
		"SSH_AUTH_SOCK": false, "AUTHOR": false, "OAUTH_CALLBACK_URL": false, "tls_cert_file": false, "session_dir": false,
		"sslCertPath": false, "auth_socket": false, "ssh_key_path": false,
		"GH_AUTH_TOKEN": true, "AUTH": true, "OAUTH_SECRET": true, "AUTH_SOCK_TOKEN": true, "password_file": true,
		"private_key_path": true, "auth_file_key": true,
	} {
		if secretish(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
	for v, want := range map[string]bool{
		"-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n": true,
		"-----BEGIN OPENSSH PRIVATE KEY-----":                            true,
		"-----BEGIN RSA PRIVATE KEY-----":                                true,
		"-----BEGIN CERTIFICATE-----\nMIIE\n-----END CERTIFICATE-----\n": false,
		"postgres://app:hunter2@db/app":                                  true,
		"redis://:hunter2@cache:6379/0":                                  true,
		"https://example.com/a:b@c":                                      false,
		"https://user@example.com/":                                      false,
		"$6$rounds=5000$salt$hash":                                       true,
		"$2b$12$abc":                                                     true,
		"$y$j9T$abc":                                                     true,
		"$argon2id$v=19$m=65536":                                         true,
		"AKIAIOSFODNN7EXAMPLE":                                           true,
		"ghp_" + strings.Repeat("a", 36):                                 true,
		"github_pat_" + strings.Repeat("a", 30):                          true,
		"xoxb-1234-5678-abcdef":                                          true,
		"sk-" + strings.Repeat("a", 40):                                  true,
		"glpat-" + strings.Repeat("a", 20):                               true,
		"nginx":                                                          false,
		"/etc/ssl/private/key.pem":                                       false,
		"disk-" + strings.Repeat("a", 40):                                false,
		"costs $5 a month":                                               false,
	} {
		if secretValue.MatchString(v) != want {
			t.Errorf("%q: %v", v, !want)
		}
	}
}

// convertPillar converts a state tree with one state, roster and the
// pillar files given, from a new directory.
func convertPillar(t *testing.T, roster string, pillar map[string]string) (string, map[string][]byte, []string) {
	t.Helper()
	dir := writeTree(t, map[string]string{"top.sls": "base:\n  '*':\n    - s\n", "s.sls": "x:\n  pkg.installed: []\n", "roster": roster})
	pdir := filepath.Join(dir, "p")
	if err := os.Mkdir(pdir, 0o755); err != nil {
		t.Fatal(err)
	}
	for k, v := range pillar {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(pdir, k)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pdir, k), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ConvertTop(dir, filepath.Join(dir, "roster"), pdir)
	if err != nil {
		t.Fatal(err)
	}
	var notes []string
	for _, i := range append(res.Review, res.Notes...) {
		notes = append(notes, i.File+": "+i.Task+": "+i.Reason)
	}
	return pdir, res.Files, append(notes, string(res.HCL))
}

// Keys under common secret names, and values that look like secrets under
// any name, never reach host data, a note or the circuit; every -pillar
// run says the rest is plain text.
func TestPillarSecrets(t *testing.T) {
	_, files, notes := convertPillar(t, "web1: 10.0.0.1\n", map[string]string{
		"top.sls": "base:\n  '*':\n    - a\n",
		"a.sls": `APIKey: LEAK1
SSHKey: LEAK2
apikey: LEAK3
privkey: LEAK4
db_pw: LEAK5
keyfile: LEAK6
auth: LEAK7
session_id: LEAK8
db_url: "postgres://app:LEAK9@db/app"
tls: |
  -----BEGIN EC PRIVATE KEY-----
  LEAK10
  -----END EC PRIVATE KEY-----
shadow: "$6$LEAK11$abc"
aws: AKIALEAK12XXXXXXXXXX
nested:
  list: [ok, "ghp_LEAK13aaaaaaaaaaaaaaaaaaaaaaaa"]
  keep: ok
monkey: banana
keyboard: us
turkey: roast
path: /etc
cert_pem: |
  -----BEGIN CERTIFICATE-----
  LEAK14
  -----END CERTIFICATE-----
`,
	})
	host := string(files["pillar/hosts/web1.yaml"])
	for p, b := range files {
		if strings.Contains(string(b), "LEAK") {
			t.Errorf("%s holds a secret:\n%s", p, b)
		}
	}
	all := strings.Join(notes, "\n")
	if strings.Contains(all, "LEAK") {
		t.Errorf("the output shows a secret:\n%s", all)
	}
	for _, k := range []string{`"monkey": "banana"`, `"keyboard": "us"`, `"turkey": "roast"`, `"path": "/etc"`, `"keep": "ok"`} {
		if !strings.Contains(host, k) {
			t.Errorf("host data lacks %s:\n%s", k, host)
		}
	}
	for _, k := range []string{"APIKey", "SSHKey", "apikey", "privkey", "db_pw", "keyfile", "auth", "session_id", "db_url", "tls", "shadow", "aws", "nested:list", "cert_pem"} {
		if !strings.Contains(all, k+",") && !strings.Contains(all, k+" and") {
			t.Errorf("no note names %s:\n%s", k, all)
		}
	}
	if want := "pillar/hosts: host data: holds every pillar value the converter didn't take for a secret, in plain text"; !strings.Contains(all, want) {
		t.Errorf("no plain text note:\n%s", all)
	}
	if !strings.Contains(string(files["pillar/hierarchy.yaml"]), "# "+PillarPlainText+"\n") {
		t.Errorf("hierarchy.yaml:\n%s", files["pillar/hierarchy.yaml"])
	}
	// A step can't read a value left out for how it looks.
	dir := writeTree(t, map[string]string{"top.sls": "base:\n  '*':\n    - s\n", "s.sls": "x:\n  pkg.installed:\n    - name: {{ pillar['url'] }}\n", "roster": "web1: 10.0.0.1\n"})
	pdir := filepath.Join(dir, "p")
	if err := os.Mkdir(pdir, 0o755); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"top.sls": "base:\n  '*':\n    - a\n", "a.sls": "url: \"https://u:LEAK@h/\"\n"} {
		if err := os.WriteFile(filepath.Join(pdir, k), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ConvertTop(dir, filepath.Join(dir, "roster"), pdir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "prints pillar ({{ pillar['url'] }}), whose value on minion web1 looks like a secret, which the converter keeps out of host data") || strings.Contains(string(res.HCL), "provider::conn3x::hostdata") {
		t.Errorf("review %v\n%s", res.Review, res.HCL)
	}
}

// Minion IDs that differ only in case, and an ID too long to name a file,
// leave their pillar unwritten, with the reason.
func TestPillarHostNames(t *testing.T) {
	long := strings.Repeat("a", 251)
	_, files, notes := convertPillar(t, "web1: 10.0.0.1\nWeb1: 10.0.0.2\nweb2: 10.0.0.3\n"+long+": 10.0.0.4\n"+long[:250]+": 10.0.0.5\n", map[string]string{
		"top.sls": "base:\n  '*':\n    - a\n",
		"a.sls":   "k: v\n",
	})
	all := strings.Join(notes, "\n")
	for _, want := range []string{
		"minion web1: has a pillar the converter can't compile, as its ID differs from Web1 only in case",
		"minion Web1: has a pillar the converter can't compile, as its ID differs from web1 only in case",
		"minion " + long + ": has a pillar the converter can't compile, as its ID can't name a host data file",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("no note %q:\n%s", want, all)
		}
	}
	for _, p := range []string{"web1", "Web1", long} {
		if files["pillar/hosts/"+p+".yaml"] != nil {
			t.Errorf("%s written", p)
		}
	}
	for _, p := range []string{"web2", long[:250]} {
		if files["pillar/hosts/"+p+".yaml"] == nil {
			t.Errorf("%s not written", p)
		}
	}
}

// YAML Salt refuses or reads as something else leaves the file for review.
func TestPillarYAMLSaltReadsApart(t *testing.T) {
	for name, c := range map[string]struct{ sls, want string }{
		"second document": {"a: 1\n---\nb: 2\n", "has more than one YAML document, which Salt refuses"},
		"set":             {"k: !!set {a, b}\n", "has a value tagged !!set, which Salt's YAML may read as something else (line 1) under k"},
		"omap":            {"k: !!omap [a: 1]\n", "tagged !!omap"},
		"pairs":           {"k: !!pairs [a: 1]\n", "tagged !!pairs"},
		"custom":          {"k: !custom {a: 1}\n", "tagged !custom"},
		"python":          {"k: !!python/tuple [1, 2]\n", "tagged !!python/tuple"},
		"str mapping":     {"k: !!str {a: 1}\n", "tagged !!str"},
		"tagged top":      {"!!omap\n- a: 1\n", "isn't a mapping of keys"},
		"set top":         {"!!set {a, b}\n", "is a mapping tagged !!set"},
	} {
		t.Run(name, func(t *testing.T) {
			_, files, notes := convertPillar(t, "web1: 10.0.0.1\n", map[string]string{"top.sls": "base:\n  '*':\n    - a\n", "a.sls": c.sls})
			if all := strings.Join(notes, "\n"); !strings.Contains(all, c.want) {
				t.Errorf("no %q in\n%s", c.want, all)
			}
			if files["pillar/hosts/web1.yaml"] != nil {
				t.Errorf("written:\n%s", files["pillar/hosts/web1.yaml"])
			}
		})
	}
	// One document, with or without its markers, still converts.
	for _, sls := range []string{"---\nk: v\n", "k: v\n...\n", "", "# only a comment\n"} {
		_, _, notes := convertPillar(t, "web1: 10.0.0.1\n", map[string]string{"top.sls": "base:\n  '*':\n    - a\n", "a.sls": sls})
		if all := strings.Join(notes, "\n"); strings.Contains(all, "can't compile") {
			t.Errorf("%q: %s", sls, all)
		}
	}
}

// Only a regular file of at most 10 MiB in the tree is read as an SLS: a
// link out of the tree, a FIFO or a device could reach anything, block or
// never end.
func TestFindRegularFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links and /dev/null")
	}
	pdir, _, _ := convertPillar(t, "web1: 10.0.0.1\n", map[string]string{"top.sls": "base:\n  '*':\n    - a\n    - b\n"})
	if err := os.Symlink("/dev/null", filepath.Join(pdir, "a.sls")); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(pdir, "b.sls"))
	if err == nil {
		err = f.Truncate(maxSLS + 1)
	}
	if err == nil {
		err = f.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := find(pdir, "a"); err == nil || !strings.Contains(err.Error(), "a.sls is a link that leads outside the tree") {
		t.Errorf("a: %v", err)
	}
	if _, _, err := find(pdir, "b"); err == nil || !strings.Contains(err.Error(), "b.sls is larger than 10 MiB") {
		t.Errorf("b: %v", err)
	}
	tp := &top{minions: []*minion{{id: "web1"}}}
	if err := tp.readPillar(pdir); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(tp.pillar.of["web1"].why, "; "); !strings.Contains(got, "the pillar SLS a is a link that leads outside the tree") {
		t.Errorf("why %s", got)
	}
}

// Minions given the same pillar SLS files share one compile.
func TestPillarCompiledOnce(t *testing.T) {
	pdir, _, _ := convertPillar(t, "web1: 10.0.0.1\n", map[string]string{"top.sls": "base:\n  '*':\n    - a\n", "a.sls": "k: v\n"})
	tp := &top{minions: []*minion{{id: "web1"}, {id: "web2"}}}
	if err := tp.readPillar(pdir); err != nil {
		t.Fatal(err)
	}
	a, b := tp.pillar.of["web1"].data, tp.pillar.of["web2"].data
	if a == nil || reflect.ValueOf(a).UnsafePointer() != reflect.ValueOf(b).UnsafePointer() {
		t.Errorf("compiled twice: %v %v", a, b)
	}
}

// Text in a state tree that looks like the converter's placeholder is
// only text.
func TestPillarPlaceholderText(t *testing.T) {
	dir := writeTree(t, map[string]string{"top.sls": "base:\n  '*':\n    - s\n", "s.sls": "x:\n  pkg.installed:\n    - name: {{ pillar['p'] }}\ny:\n  pkg.installed:\n    - name: C3XPILLAR0X\n", "roster": "web1: 10.0.0.1\n"})
	pdir := filepath.Join(dir, "p")
	if err := os.Mkdir(pdir, 0o755); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"top.sls": "base:\n  '*':\n    - a\n", "a.sls": "p: vim\n"} {
		if err := os.WriteFile(filepath.Join(pdir, k), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ConvertTop(dir, filepath.Join(dir, "roster"), pdir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) > 0 || !strings.Contains(string(res.HCL), `name = "C3XPILLAR0X"`) || !strings.Contains(string(res.HCL), `.values["p"]`) {
		t.Errorf("review %v\n%s", res.Review, res.HCL)
	}
}

// A circuit that reads pillar calls provider::conn3x::hostdata, which
// OpenTofu resolves only for a provider in required_providers, so the file
// names conn3x there, once; one that reads no pillar has no terraform block.
func TestPillarRequiresProvider(t *testing.T) {
	res, err := ConvertTop(filepath.Join(pillarFixtures, "states"), filepath.Join(pillarFixtures, "roster"), filepath.Join(pillarFixtures, "pillar"))
	if err != nil {
		t.Fatal(err)
	}
	const want = "terraform {\n  required_providers {\n    conn3x = {\n      source = \"terraform.io/builtin/conn3x\"\n    }\n  }\n}\n"
	if !strings.Contains(string(res.HCL), "provider::conn3x::hostdata") || strings.Count(string(res.HCL), want) != 1 || strings.Count(string(res.HCL), "terraform {") != 1 {
		t.Errorf("no single required_providers block for conn3x:\n%s", res.HCL)
	}
	res, err = ConvertTop(filepath.Join(pillarFixtures, "states"), filepath.Join(pillarFixtures, "roster"), "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(res.HCL), "provider::") || strings.Contains(string(res.HCL), "terraform {") {
		t.Errorf("without -pillar:\n%s", res.HCL)
	}
}
