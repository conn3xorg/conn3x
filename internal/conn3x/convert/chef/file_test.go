// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// entry is one path on the host, as written.rb records it.
type entry struct {
	Path   string `json:"path"`
	Type   string `json:"type"`
	Mode   string `json:"mode"`
	Owner  string `json:"owner"`
	Group  string `json:"group"`
	SHA256 string `json:"sha256,omitempty"`
	Target string `json:"target,omitempty"`
}

const fixtureDir = "/srv/conn3x-fixture"

// TestWrittenMatchesCinc holds what the converted steps leave under
// /srv/conn3x-fixture to what Cinc Client left there, as chef.gen.sh
// recorded it, for each recipe of the written cookbook. Where they differ,
// the converter has to say so in a note, or leave the resource for review,
// and the record shows why: Cinc failed on a missing parent, replaced a
// regular file with a link, kept the mode of a file already there, or
// refused a short checksum. Two resources on one path stay for review, so
// what's compared is what the steps around them leave.
func TestWrittenMatchesCinc(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "written.cinc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cinc map[string]struct {
		OK      bool    `json:"ok"`
		Written []entry `json:"written"`
	}
	if err := json.Unmarshal(b, &cinc); err != nil {
		t.Fatal(err)
	}
	const short = "has a checksum shorter than a SHA-256's 64 hex digits at line 5, which Chef refuses as a mismatch even when it's the start of the right one"
	cases := map[string]struct {
		ok     bool
		differ string
		review []string
		note   string
	}{
		// Each path Cinc made, the default modes and the parents of a
		// recursive directory among them, the steps make the same.
		"written::default":        {ok: true},
		"written::missing_parent": {differ: fixtureDir + "/no", note: "Without recursive true, Chef fails when the parent directory is missing"},
		// Cinc replaced the regular file with the link.
		"written::link_over_file": {ok: true, differ: fixtureDir + "/link", review: twice("link_over_file", "link", "link", 7, 11)},
		// Cinc refused to delete a regular file at a link's path ("Not a
		// symbolic link") and stopped.
		"written::link_delete_file": {differ: fixtureDir + "/link", review: twice("link_delete_file", "link", "link", 3, 7)},
		// Cinc kept the first one's mode 0600 for the second's content.
		"written::keep_mode": {ok: true, differ: fixtureDir + "/f", review: twice("keep_mode", "f", "file", 3, 8)},
		// Cinc refused the right SHA-256's first 8 digits as it did 8 wrong
		// ones, downloading nothing.
		"written::short_checksum":       {review: []string{short}},
		"written::short_checksum_wrong": {review: []string{short}},
	}
	if !slices.Equal(slices.Sorted(maps.Keys(cinc)), slices.Sorted(maps.Keys(cases))) {
		t.Fatalf("written.cinc.json has %v", slices.Sorted(maps.Keys(cinc)))
	}
	for recipe, c := range cases {
		t.Run(recipe, func(t *testing.T) {
			rec := cinc[recipe]
			res, err := Convert(filepath.Join(cookbooks, "written"), recipe, []string{cookbooks})
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case len(res.Review) != len(c.review) || !slices.EqualFunc(res.Review, c.review, func(i convert.Issue, want string) bool { return strings.HasPrefix(i.Reason, want) }):
				t.Fatalf("%+v", res.Review)
			case rec.OK != c.ok:
				t.Fatalf("Cinc's run ok: %v", rec.OK)
			case !strings.Contains(string(res.HCL), c.note):
				t.Fatalf("no note %q:\n%s", c.note, res.HCL)
			}
			got := apply(t, res)
			want := map[string]entry{}
			paths := maps.Clone(got)
			for _, e := range rec.Written {
				want[e.Path], paths[e.Path] = e, e
			}
			var differ []string
			for _, p := range slices.Sorted(maps.Keys(paths)) {
				if got[p] != want[p] {
					differ = append(differ, p)
					if c.differ == "" || p != c.differ && !strings.HasPrefix(p, c.differ+"/") {
						t.Errorf("%s: steps leave %+v, Cinc left %+v", p, got[p], want[p])
					}
				}
			}
			if c.differ != "" && (len(differ) == 0 || differ[0] != c.differ) {
				t.Errorf("steps and Cinc differ at %v, not %s", differ, c.differ)
			}
		})
	}
}

// twice is what the written cookbook's recipe leaves for review when the
// file resource at line first and the kind resource at line then both
// write fixtureDir/name.
func twice(recipe, name, kind string, first, then int) []string {
	at := "written/recipes/" + recipe + ".rb line "
	return []string{
		fmt.Sprintf("goes to review with the %s resource at %s%d, which writes the same file, %s/%s, as this one", kind, at, then, fixtureDir, name),
		fmt.Sprintf("writes the same file, %s/%s, as the file resource at %s%d", fixtureDir, name, at, first),
	}
}

// apply is what the steps of res leave under fixtureDir on a host where it
// starts out missing, as the module pages describe each step, up to the
// first step that stops with an error.
func apply(t *testing.T, res convert.Result) map[string]entry {
	t.Helper()
	f, diags := hclsyntax.ParseConfig(res.HCL, "main.tf", hcl.InitialPos)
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
					return cty.NilVal, fmt.Errorf("no file %s", args[0].AsString())
				}
				return cty.StringVal(string(b)), nil
			},
		})},
	}
	host := map[string]entry{}
	parents := func(p string) {
		for d := path.Dir(p); d == fixtureDir || strings.HasPrefix(d, fixtureDir+"/"); d = path.Dir(d) {
			if _, ok := host[d]; !ok {
				host[d] = entry{Path: d, Type: "directory", Mode: "0755", Owner: "root", Group: "root"}
			}
		}
	}
	for _, cb := range f.Body.(*hclsyntax.Body).Blocks {
		for _, sb := range cb.Body.Blocks {
			if sb.Type != "step" {
				continue
			}
			blk := sb.Body.Blocks[0]
			a := map[string]string{}
			for k, attr := range blk.Body.Attributes {
				v, diags := attr.Expr.Value(ctx)
				if diags.HasErrors() {
					t.Fatal(diags)
				}
				a[k] = v.AsString()
			}
			p := a["path"]
			if blk.Type == "download" {
				p = a["dest"]
			}
			have, there := host[p]
			kind := map[string]string{"file": "file", "download": "file", "directory": "directory", "link": "link"}[blk.Type]
			if there && have.Type != kind {
				// Every one of these steps stops with an error at a path that
				// holds something of another type.
				return host
			}
			if a["state"] == "absent" {
				delete(host, p)
				continue
			}
			// A step keeps the owner and group it isn't given.
			if !there {
				have = entry{Owner: "root", Group: "root"}
			}
			e := entry{Path: p, Type: kind, Mode: a["mode"], Owner: or(a["owner"], have.Owner), Group: or(a["group"], have.Group)}
			switch blk.Type {
			case "file":
				sum := sha256.Sum256([]byte(a["content"] + a["content_wo"]))
				e.SHA256 = hex.EncodeToString(sum[:])
				e.Mode = or(e.Mode, map[bool]string{true: "0600", false: "0644"}[a["content_wo"] != ""])
				parents(p)
			case "download":
				e.SHA256, e.Mode = a["sha256"], or(e.Mode, "0644")
				parents(p)
			case "directory":
				e.Mode = or(e.Mode, "0755")
				parents(p)
			case "link":
				e = entry{Path: p, Type: "link", Mode: "0777", Owner: "root", Group: "root", Target: a["target"]}
			}
			host[p] = e
		}
	}
	return host
}

// A cookbook_file whose text sets a secret in a form SecretValue didn't
// read before #2051 stays for review, and nothing the converter prints
// holds the value.
func TestCookbookFileSecretForms(t *testing.T) {
	for name, text := range map[string]string{
		"requirepass":     "bind 127.0.0.1\nrequirepass S3NT1NELa\n",
		"masterauth":      "masterauth \"S3NT1NELb\"\n",
		"netrc":           "machine h.example.com\nlogin bob\npassword S3NT1NELc\n",
		"auth_key":        "auth_key = S3NT1NELd\n",
		"secret_key_base": "SECRET_KEY_BASE=S3NT1NELe\n",
		"colon equals":    "db_password := S3NT1NELf\n",
		"encryption_key":  "[app]\nencryption_key: 'S3NT1NELg'\n",
	} {
		t.Run(name, func(t *testing.T) {
			res, err := cookbook(t, map[string]string{"recipes/default.rb": "cookbook_file '/etc/app.conf'\n", "files/default/app.conf": text})
			if err != nil {
				t.Fatal(err)
			}
			if res.Converted != 0 || len(res.Review) != 1 || !strings.Contains(res.Review[0].Reason, "looks like it holds a secret") {
				t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
			}
			if out := printed(res); strings.Contains(out, "S3NT1NEL") {
				t.Errorf("the secret is shown:\n%s", out)
			}
		})
	}
}

// printed is everything the converter prints for res: the report, with
// reviews and notes, the variables, the HCL and any file it writes.
func printed(res convert.Result) string {
	var out strings.Builder
	convert.Report(res, &out, true)
	fmt.Fprintf(&out, "%+v %+v %v\n%s", res.Review, res.Notes, res.Variables, res.HCL)
	for p, b := range res.Files {
		fmt.Fprintf(&out, "%s\n%s", p, b)
	}
	return out.String()
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// A cookbook_file's source converts when it's in files/default/ or files/
// alone, and is read back with file() from files/COOKBOOK/ beside the
// circuit; anything else leaves the resource for review.
func TestCookbookFile(t *testing.T) {
	for _, c := range []struct {
		name, recipe string
		files        map[string]string
		file, why    string
	}{
		{"default", "cookbook_file '/etc/motd'", map[string]string{"files/default/motd": "hi\n"}, "files/a/default/motd", ""},
		{"root", "cookbook_file '/etc/motd' do\n  source 'motd'\n  cookbook 'a'\nend", map[string]string{"files/motd": "hi\n"}, "files/a/motd", ""},
		{"subdirectory", "cookbook_file '/etc/app.conf' do\n  source 'conf/app.conf'\nend", map[string]string{"files/default/conf/app.conf": "x = 1\n"}, "files/a/default/conf/app.conf", ""},
		// Chef takes the base name of the title, not of path.
		{"title, not path", "cookbook_file 'app-config' do\n  path '/etc/app/config.yml'\nend", map[string]string{"files/default/app-config": "a\n", "files/default/config.yml": "b\n"}, "files/a/default/app-config", ""},
		{"escaped names", "cookbook_file '/etc/motd' do\n  source 'a${b}%{c}\"d'\nend", map[string]string{"files/default/a${b}%{c}\"d": "${x}\n"}, "files/a/default/a${b}%{c}\"d", ""},
		{"backslashes", "cookbook_file '/etc/motd' do\n  source '..\\..\\metadata.rb'\nend", nil, "", `has the source ..\..\metadata.rb, which isn't a plain path in the cookbook's files/`},
		{"private key", "cookbook_file '/root/.ssh/id_rsa'", map[string]string{"files/default/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"}, "", "has the source files/default/id_rsa, which looks like it holds a secret, such as a private key"},
		{"password line", "cookbook_file '/etc/app.conf'", map[string]string{"files/default/app.conf": "user = app\npassword = hunter2\n"}, "", "has the source files/default/app.conf, which looks like it holds a secret"},
		{"password_file line", "cookbook_file '/etc/app.conf'", map[string]string{"files/default/app.conf": "password_file = /etc/x\n"}, "files/a/default/app.conf", ""},
		{"password placeholder", "cookbook_file '/etc/app.conf'", map[string]string{"files/default/app.conf": "password = ${DB_PASSWORD}\ntoken: '{{ token }}'\n"}, "files/a/default/app.conf", ""},
		{"other cookbook", "cookbook_file '/etc/motd' do\n  cookbook 'b'\nend", nil, "", "takes its source from another cookbook at line 2"},
		{"sources", "cookbook_file '/etc/motd' do\n  source ['motd', 'motd.dist']\nend", nil, "", "gives source something other than one file's name at line 2"},
		{"outside files", "cookbook_file '/etc/motd' do\n  source '../metadata.rb'\nend", nil, "", "has the source ../metadata.rb, which isn't a plain path in the cookbook's files/"},
		{"missing", "cookbook_file '/etc/motd'", nil, "", "has the source motd, which isn't a file in the cookbook's files/"},
		{"specific too", "cookbook_file '/etc/motd'", map[string]string{"files/default/motd": "a\n", "files/ubuntu/motd": "b\n"}, "", "has the source motd in more than one place in files/, default/motd, ubuntu/motd, where Chef picks one"},
		{"default and root", "cookbook_file '/etc/motd'", map[string]string{"files/default/motd": "a\n", "files/motd": "b\n"}, "", "has the source motd in more than one place in files/, default/motd, motd, where Chef picks one"},
		{"specific only", "cookbook_file '/etc/motd'", map[string]string{"files/host-web1/motd": "a\n"}, "", "has the source motd only in files/host-web1/motd, which Chef uses only on a host whose name or platform matches it"},
		{"binary", "cookbook_file '/etc/motd'", map[string]string{"files/default/motd": "\xff\xfe"}, "", "has the source files/default/motd, which isn't UTF-8 text, the only kind file() reads"},
		{"not NFC", "cookbook_file '/etc/motd'", map[string]string{"files/default/motd": "café\n"}, "", "has the source files/default/motd, with text that isn't in Unicode NFC"},
		{"too large", "cookbook_file '/etc/motd'", map[string]string{"files/default/motd": strings.Repeat("x", maxFile+1)}, "", "has a source the converter can't read: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"recipes/default.rb": c.recipe + "\n"}
			maps.Copy(files, c.files)
			res, err := cookbook(t, files)
			if err != nil {
				t.Fatal(err)
			}
			if c.why != "" {
				if res.Converted != 0 || len(res.Review) != 1 || !strings.HasPrefix(res.Review[0].Reason, c.why) || len(res.Files) != 0 {
					t.Fatalf("converted %d, review %+v", res.Converted, res.Review)
				}
				return
			}
			src := c.files["files/"+strings.TrimPrefix(c.file, "files/a/")]
			if len(res.Review) != 0 || len(res.Files) != 1 || string(res.Files[c.file]) != src {
				t.Fatalf("review %+v, files %v\n%s", res.Review, slices.Collect(maps.Keys(res.Files)), res.HCL)
			}
			// The step's file() reads that file back, its name escaped.
			sum := sha256.Sum256([]byte(src))
			for _, e := range apply(t, res) {
				if e.SHA256 != hex.EncodeToString(sum[:]) {
					t.Fatalf("the step writes %+v\n%s", e, res.HCL)
				}
			}
		})
	}
}
