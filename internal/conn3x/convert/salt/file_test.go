// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/modules/edit"
)

// What the converted steps of file.written leave on a host is what Salt
// wrote for that SLS, which salt.gen.py read into written.salt.json: each
// path's type and mode, and each file's SHA-256. The content of a step
// comes from its content attribute, or from the copy -out writes beside
// the circuit; a step without mode gets its step's default. A replace step
// edits what the steps before it left, as the module does on the host.
func TestWrittenMatchesSalt(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "written.salt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string][]string
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	res, err := Convert(fixtures, "file.written")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) > 0 {
		t.Fatalf("review %v", res.Review)
	}
	f, diags := hclsyntax.ParseConfig(res.HCL, "written.tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	ctx := &hcl.EvalContext{
		Variables: map[string]cty.Value{"path": cty.ObjectVal(map[string]cty.Value{"module": cty.StringVal(".")})},
		Functions: map[string]function.Function{"file": function.New(&function.Spec{
			Params: []function.Parameter{{Name: "path", Type: cty.String}},
			Type:   function.StaticReturnType(cty.String),
			Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
				b, ok := res.Files[strings.TrimPrefix(args[0].AsString(), "./")]
				if !ok {
					t.Errorf("%s isn't among the files written beside the circuit", args[0].AsString())
				}
				return cty.StringVal(string(b)), nil
			},
		})},
	}
	got := map[string][]string{}
	content := map[string]string{}
	for _, c := range f.Body.(*hclsyntax.Body).Blocks {
		for _, st := range c.Body.Blocks {
			if st.Type != "step" {
				continue
			}
			blk := st.Body.Blocks[0]
			attr := func(k, def string) string {
				a, ok := blk.Body.Attributes[k]
				if !ok {
					return def
				}
				v, diags := a.Expr.Value(ctx)
				if diags.HasErrors() {
					t.Fatal(diags)
				}
				return v.AsString()
			}
			p := attr("path", "")
			switch blk.Type {
			case "file":
				content[p] = attr("content", "")
				got[p] = []string{"file", attr("mode", "0644"), ""}
			case "replace":
				if content[p], err = edit.ApplyReplace(content[p], edit.Replace{Regexp: attr("regexp", ""), With: attr("replace", "")}); err != nil {
					t.Errorf("%s: %v", p, err)
				}
			case "directory":
				got[p] = []string{"directory", attr("mode", "0755")}
			default:
				t.Errorf("%s: a %s step", p, blk.Type)
			}
		}
	}
	for p, c := range content {
		sum := sha256.Sum256([]byte(c))
		got[p][2] = hex.EncodeToString(sum[:])
	}
	for p, w := range want {
		if !slices.Equal(got[p], w) {
			t.Errorf("%s: steps leave %q, Salt wrote %q", p, got[p], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("steps for %d paths, Salt wrote %d", len(got), len(want))
	}
}

// Salt's YAML loader and normalize_mode, case by case, from
// salt/utils/yamlloader.py and salt/utils/files.py.
func TestSaltMode(t *testing.T) {
	for src, want := range map[string]string{
		"644": "0644", "0644": "0644", "00644": "0644", "'0644'": "0644", `"644"`: "0644",
		"0o750": "0750", "2755": "2755", "0": "0000", `"'600'"`: "0600",
		"0x1a4": "", "420.0": "", "u+rw": "", "true": "", "10644": "", "+644": "", "0_644": "", "~": "",
	} {
		var n yaml.Node
		if err := yaml.Unmarshal([]byte("m: "+src), &n); err != nil {
			t.Fatal(err)
		}
		m, ok := saltMode(n.Content[0].Content[1])
		if !ok {
			m = ""
		}
		if m != want {
			t.Errorf("%s: %q, want %q", src, m, want)
		}
	}
}

// Python's str.splitlines.
func TestSplitlines(t *testing.T) {
	for in, want := range map[string][]string{
		"":                  nil,
		"a":                 {"a"},
		"a\n":               {"a"},
		"a\n\nb":            {"a", "", "b"},
		"a\r\nb\rc":         {"a", "b", "c"},
		"a\r\r\nb":          {"a", "", "b"},
		"a\vb\fc\x1cd\x1de": {"a", "b", "c", "d", "e"},
		"a\x1eb\u0085c":     {"a", "b", "c"},
		"a\u2028b\u2029c\t": {"a", "b", "c\t"},
	} {
		if got := splitlines(in); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// A path in the state tree that HCL would read as a template still reaches
// file() as it is.
func TestTreeSourceQuoted(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.sls"), []byte("/etc/a:\n  file.managed:\n    - source: salt://${x}%{y}\"z\n    - mode: 644\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "${x}%{y}\"z"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Convert(dir, "a")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.HCL), `content = file("${path.module}/files/$${x}%%{y}\"z")`) || string(res.Files["files/${x}%{y}\"z"]) != "hi\n" {
		t.Errorf("files %q:\n%s", res.Files, res.HCL)
	}
}

// A salt:// source with a line that sets a password stays for review; one
// that names a password file, or a template placeholder, converts.
func TestTreeSourceSecretLine(t *testing.T) {
	for name, want := range map[string]string{
		"password = hunter2\n":                          "copies salt://app.conf, which looks like it holds a secret",
		"password_file = /etc/x\n":                      "",
		"password = ${DB_PASSWORD}\ntoken: '{{ x }}'\n": "",
	} {
		dir := writeTree(t, map[string]string{"a.sls": "/etc/app.conf:\n  file.managed:\n    - source: salt://app.conf\n", "app.conf": name})
		res, err := Convert(dir, "a")
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case want == "" && (len(res.Review) != 0 || res.Files["files/app.conf"] == nil):
			t.Errorf("%q: review %+v", name, res.Review)
		case want != "" && (len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Reason, want) || len(res.Files) != 0 || strings.Contains(string(res.HCL), "hunter2")):
			t.Errorf("%q: review %+v\n%s", name, res.Review, res.HCL)
		}
	}
}

// Patterns Salt matches over bytes and Go over characters.
func TestBytesRegexp(t *testing.T) {
	for p, same := range map[string]bool{
		"^a.*$": true, "^name=(.*)$": true, "#[^#\n]+$": true, "x(.+)": true, "[a-z]+": true, "a|b": true,
		"a.c": false, ".?": false, "x.+?y": false, "^(.*)=(.*)$": false, ".{2,}": false, "(?:a.)*": false, "[^#]": false, "é": false,
	} {
		if got := bytesRegexp(p) == ""; got != same {
			t.Errorf("%q: same %v, want %v", p, got, same)
		}
	}
}

// _get_flags in salt/modules/file.py, for re.MULTILINE alone.
func TestMultilineOnly(t *testing.T) {
	for src, want := range map[string]bool{
		"": true, "f: 8": true, "f: MULTILINE": true, "f: multiline": true, "f: [MULTILINE]": true, "f: [Multiline, MULTILINE]": true,
		"f: 0": false, "f: 10": false, "f: '8'": false, "f: M": false, "f: []": false, "f: ~": false, "f: [MULTILINE, DOTALL]": false, "f: {a: 1}": false,
	} {
		var n *yaml.Node
		if src != "" {
			var doc yaml.Node
			if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
				t.Fatal(err)
			}
			n = doc.Content[0].Content[1]
		}
		if got := multilineOnly(n); got != want {
			t.Errorf("%q: %v, want %v", src, got, want)
		}
	}
}

// A salt:// source with a backslash, which Windows reads as a separator,
// can't climb out of the state tree there either: os.Root refuses it.
func TestSourceBackslashParent(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "tree")
	for p, s := range map[string]string{
		filepath.Join(dir, "s.sls"):              "/etc/x:\n  file.managed:\n    - source: salt://..\\out\\secret.txt\n",
		filepath.Join(base, "out", "secret.txt"): "hunter2-outside\n",
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Convert(dir, "s")
	if err != nil {
		t.Fatal(err)
	}
	all, _ := json.Marshal(res)
	for _, b := range res.Files {
		all = append(all, b...)
	}
	if len(res.Review) != 1 || strings.Contains(string(all), "hunter2") {
		t.Errorf("review %+v\n%s", res.Review, all)
	}
}

// An http or https source whose query or fragment names a secret, or a
// signed URL's signature, or that holds a token, stays for review, since
// a download step keeps its URL in the plan and state (#2051). Nothing
// the converter prints holds the value; a plain query converts.
func TestDownloadSourceSecret(t *testing.T) {
	for q, review := range map[string]bool{
		"a?token=S3NT1NEL1": true,
		"a?X-Amz-Credential=AKID%2F2026&X-Amz-Signature=S3NT1NEL2": true,
		"a?sv=2024-01-01&sig=S3NT1NEL3":                            true,
		"a?X-Goog-Signature=S3NT1NEL4":                             true,
		"a?access_token=S3NT1NEL5":                                 true,
		"a?api_key=S3NT1NEL6":                                      true,
		"a?password=S3NT1NEL7":                                     true,
		"a#access_token=S3NT1NEL8":                                 true,
		"ghp_S3NT1NEL9aaaaaaaaaaaaaaaaaaaa/a.tgz":                  true,
		"a.tgz?version=1.2&arch=amd64":                             false,
	} {
		t.Run(q, func(t *testing.T) {
			dir := writeTree(t, map[string]string{"a.sls": "/opt/a:\n  file.managed:\n    - source: 'https://h.example/" + q + "'\n    - source_hash: " + strings.Repeat("a", 64) + "\n"})
			res, err := Convert(dir, "a")
			if err != nil {
				t.Fatal(err)
			}
			if got := len(res.Review) == 1; got != review {
				t.Fatalf("review %v, want %v: %+v", got, review, res.Review)
			}
			if !review {
				return
			}
			var out strings.Builder
			convert.Report(res, &out, true)
			fmt.Fprintf(&out, "%+v %+v %v\n%s", res.Review, res.Notes, res.Variables, res.HCL)
			for p, b := range res.Files {
				fmt.Fprintf(&out, "%s\n%s", p, b)
			}
			if strings.Contains(out.String(), "S3NT1NEL") {
				t.Errorf("the secret is shown:\n%s", out.String())
			}
		})
	}
}

// A .netrc line, a signed URL in a git name or target or a command, and a
// source the converter can't read, each stay for review with nothing the
// converter prints holding the secret, S3NT1NEL or Q7zK, a value too
// short for secretDirective (#2555). The plain forms convert.
func TestSecretNetrcCommandURLs(t *testing.T) {
	const hash = "    - source_hash: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
	for name, c := range map[string]struct {
		sls    string
		review bool
	}{
		"netrc machine":        {"/root/.netrc:\n  file.managed:\n    - contents: 'machine h.example login bob password S3NT1NEL1'\n", true},
		"netrc default":        {"/root/.netrc:\n  file.managed:\n    - contents: 'default login x password S3NT1NEL2'\n", true},
		"netrc in echo":        {"netrc:\n  cmd.run:\n    - name: echo \"machine h login bob password S3NT1NEL3\" > /root/.netrc\n    - creates: /root/.netrc\n", true},
		"git sig":              {"app:\n  git.latest:\n    - name: https://h.example/r.git?sv=1&sig=S3NT1NEL4\n    - target: /opt/r\n", true},
		"git upper":            {"app:\n  git.latest:\n    - name: HTTPS://h.example/r.git?sig=S3NT1NEL5\n    - target: /opt/r\n", true},
		"git target":           {"app:\n  git.latest:\n    - name: https://h.example/r.git\n    - target: /opt/r?token=S3NT1NEL6\n", true},
		"git ftp login":        {"app:\n  git.latest:\n    - name: ftp://u:S3NT1NEL7@h.example/r.git\n    - target: /opt/r\n", true},
		"curl name":            {"fetch:\n  cmd.run:\n    - name: curl -fsSL 'https://b.s3.amazonaws.com/a?X-Amz-Signature=S3NT1NEL8' -o /tmp/a\n    - creates: /tmp/a\n", true},
		"curl id":              {"curl -fsSL https://h.example/a?sig=S3NT1NEL9 -o /tmp/a:\n  cmd.run:\n    - creates: /tmp/a\n", true},
		"wget unless":          {"fetch:\n  cmd.run:\n    - name: /usr/local/bin/setup\n    - unless: wget -q https://h.example/ok?sig=S3NT1NELa\n", true},
		"upper source":         {"/opt/a:\n  file.managed:\n    - source: HTTPS://h.example/a?sig=S3NT1NELb\n" + hash, true},
		"salt source sig":      {"/opt/a:\n  file.managed:\n    - source: salt://a?sig=S3NT1NELc\n", true},
		"id sig":               {"https://h.example/a?sig=S3NT1NELd:\n  pkg.installed:\n    - name: nginx\n", true},
		"netrc two lines":      {"/root/.netrc:\n  file.managed:\n    - contents: \"machine h.example\\n  login bob password S3NT1NELe\"\n", true},
		"netrc crlf":           {"/root/.netrc:\n  file.managed:\n    - contents: \"machine h.example\\r\\nlogin bob password S3NT1NELf\"\n", true},
		"netrc three lines":    {"/root/.netrc:\n  file.managed:\n    - contents: \"machine h.example\\nlogin bob\\npassword Q7zK\"\n", true},
		"netrc second machine": {"/root/.netrc:\n  file.managed:\n    - contents: \"machine a login u machine b login v password S3NT1NELh\"\n", true},
		"netrc port":           {"/root/.netrc:\n  file.managed:\n    - contents: \"machine h.example port 21 login bob password S3NT1NELi\"\n", true},
		"netrc prose 5":        {"/etc/motd:\n  file.managed:\n    - contents: \"login bob password x\\nmachine h\"\n", false},
		"git plain":            {"app:\n  git.latest:\n    - name: https://github.com/example/app.git\n    - target: /opt/app\n", false},
		"curl plain":           {"fetch:\n  cmd.run:\n    - name: curl -fsSL https://example.com/file.tgz -o /tmp/file.tgz\n    - creates: /tmp/file.tgz\n", false},
		"password prose":       {"/etc/motd:\n  file.managed:\n    - contents: 'the password is required; login as root, then the password prompt shows'\n", false},
		"netrc prose 1":        {"/etc/motd:\n  file.managed:\n    - contents: '# Disable root login with password authentication'\n", false},
		"netrc prose 2":        {"/etc/motd:\n  file.managed:\n    - contents: 'After login change password immediately'\n", false},
		"netrc prose 3":        {"/etc/motd:\n  file.managed:\n    - contents: 'login failed password incorrect'\n", false},
		"netrc prose 4":        {"/etc/motd:\n  file.managed:\n    - contents: 'the machine learning password manager'\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := Convert(writeTree(t, map[string]string{"a.sls": c.sls}), "a")
			if err != nil {
				t.Fatal(err)
			}
			if got := len(res.Review) == 1 && res.Converted == 0; got != c.review || !c.review && (len(res.Review) != 0 || res.Converted != 1) {
				t.Fatalf("converted %d, review %+v, want review %v", res.Converted, res.Review, c.review)
			}
			var out strings.Builder
			convert.Report(res, &out, true)
			fmt.Fprintf(&out, "%+v %+v %v\n%s", res.Review, res.Notes, res.Variables, res.HCL)
			for p, b := range res.Files {
				fmt.Fprintf(&out, "%s\n%s", p, b)
			}
			if strings.Contains(out.String(), "S3NT1NEL") || strings.Contains(out.String(), "Q7zK") {
				t.Errorf("the secret is shown:\n%s", out.String())
			}
		})
	}
}
