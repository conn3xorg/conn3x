// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// pathRec is one path on the host, as ../chef/testdata/written.rb records it.
type pathRec struct {
	Path   string `json:"path"`
	Type   string `json:"type"`
	Mode   string `json:"mode"`
	Owner  string `json:"owner"`
	Group  string `json:"group"`
	SHA256 string `json:"sha256,omitempty"`
	Target string `json:"target,omitempty"`
}

const fixtureDir = "/srv/conn3x-fixture"

// TestWrittenMatchesOpenVox holds what the converted steps leave under
// /srv/conn3x-fixture to what OpenVox left there, as puppet.gen.sh
// recorded it in written.openvox.json, for each class of the written
// fixture module, starting from what puppet.gen.sh set up for it. Where
// they differ, or a step stops where Puppet goes on, the circuit has to
// say so in a note, and the record shows why: Puppet fails on a missing
// parent, replaces a regular file with a link, keeps the mode of what's
// already there, and with ensure => absent removes a link and leaves a
// directory alone.
func TestWrittenMatchesOpenVox(t *testing.T) {
	b, err := os.ReadFile("testdata/written.openvox.json")
	if err != nil {
		t.Fatal(err)
	}
	var ov map[string]struct {
		OK      bool      `json:"ok"`
		Written []pathRec `json:"written"`
	}
	if err := json.Unmarshal(b, &ov); err != nil {
		t.Fatal(err)
	}
	dir := func(p, mode string) pathRec {
		return pathRec{Path: fixtureDir + p, Type: "directory", Mode: mode, Owner: "root", Group: "root"}
	}
	top := dir("", "0755")
	plain := pathRec{Path: fixtureDir + "/link", Type: "file", Mode: "0644", Owner: "root", Group: "root", SHA256: sum("a regular file\n")}
	link := pathRec{Path: fixtureDir + "/f", Type: "link", Mode: "0777", Owner: "root", Group: "root", Target: "/etc/hostname"}
	absent := "Puppet removes a link at the path, and leaves a directory there alone"
	cases := map[string]struct {
		setup  []pathRec // what puppet.gen.sh leaves before the run
		ok     bool      // Puppet's run succeeded
		differ string    // the first path the steps leave otherwise
		stops  bool      // a step stops with an error
		note   string
	}{
		// Every path OpenVox made, with the default modes, the search bits
		// it adds to a directory's mode, and a source from files/.
		"written::basic":               {ok: true},
		"written::missing_parent":      {differ: fixtureDir, note: parentNote},
		"written::file_missing_parent": {differ: fixtureDir, note: parentNote},
		"written::link_over_file":      {setup: []pathRec{top, plain}, ok: true, differ: fixtureDir + "/link", stops: true, note: "Puppet replaces a regular file at the path with the link"},
		// OpenVox refused to replace a directory with a link, as a link
		// step does.
		"written::link_over_dir": {setup: []pathRec{top, dir("/link", "0755")}, stops: true},
		"written::keep_mode":     {setup: []pathRec{top, {Path: fixtureDir + "/f", Type: "file", Mode: "0600", Owner: "root", Group: "root", SHA256: sum("old\n")}}, ok: true, differ: fixtureDir + "/f", note: "Set mode if this file isn't meant to be 0644. The resource sets none, so Puppet leaves the mode of one that's already there"},
		"written::keep_mode_dir": {setup: []pathRec{top, dir("/f", "0700")}, ok: true, differ: fixtureDir + "/f", note: "Set mode if this directory isn't meant to be 0755"},
		"written::absent_dir":    {setup: []pathRec{top, dir("/f", "0700")}, ok: true, stops: true, note: absent},
		"written::absent_link":   {setup: []pathRec{top, link}, ok: true, differ: fixtureDir + "/f", stops: true, note: absent},
	}
	if !slices.Equal(slices.Sorted(maps.Keys(ov)), slices.Sorted(maps.Keys(cases))) {
		t.Fatalf("written.openvox.json has %v", slices.Sorted(maps.Keys(ov)))
	}
	for class, c := range cases {
		t.Run(class, func(t *testing.T) {
			rec := ov[class]
			res, err := ConvertClass("testdata/written", class)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case len(res.Review) > 0:
				t.Fatalf("%+v", res.Review)
			case rec.OK != c.ok:
				t.Fatalf("OpenVox's run ok: %v", rec.OK)
			case !strings.Contains(string(res.HCL), c.note):
				t.Fatalf("no note %q:\n%s", c.note, res.HCL)
			}
			host := map[string]pathRec{}
			for _, e := range c.setup {
				host[e.Path] = e
			}
			if stopped := apply(t, res, host); stopped != c.stops {
				t.Errorf("a step stopped: %v", stopped)
			}
			want := map[string]pathRec{}
			paths := maps.Clone(host)
			for _, e := range rec.Written {
				want[e.Path], paths[e.Path] = e, e
			}
			var differ []string
			for _, p := range slices.Sorted(maps.Keys(paths)) {
				if host[p] != want[p] {
					differ = append(differ, p)
					if c.differ == "" || p != c.differ && !strings.HasPrefix(p, c.differ+"/") {
						t.Errorf("%s: steps leave %+v, OpenVox left %+v", p, host[p], want[p])
					}
				}
			}
			if c.differ != "" && (len(differ) == 0 || differ[0] != c.differ) {
				t.Errorf("steps and OpenVox differ at %v, not %s", differ, c.differ)
			}
		})
	}
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// apply runs the steps of res on host, as the module pages describe each
// step, and says whether one stopped with an error.
func apply(t *testing.T, res convert.Result, host map[string]pathRec) bool {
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
	parents := func(p string) {
		for d := path.Dir(p); d == fixtureDir || strings.HasPrefix(d, fixtureDir+"/"); d = path.Dir(d) {
			if _, ok := host[d]; !ok {
				host[d] = pathRec{Path: d, Type: "directory", Mode: "0755", Owner: "root", Group: "root"}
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
			have, there := host[p]
			if there && have.Type != blk.Type {
				// Each of these steps stops at a path that holds something
				// of another type.
				return true
			}
			if a["state"] == "absent" {
				delete(host, p)
				continue
			}
			// A step keeps the owner and group it isn't given.
			if !there {
				have = pathRec{Owner: "root", Group: "root"}
			}
			e := pathRec{Path: p, Type: blk.Type, Mode: a["mode"], Owner: or(a["owner"], have.Owner), Group: or(a["group"], have.Group)}
			switch blk.Type {
			case "file":
				e.SHA256, e.Mode = sum(a["content"]), or(e.Mode, "0644")
				parents(p)
			case "directory":
				e.Mode = or(e.Mode, "0755")
				parents(p)
			case "link":
				e = pathRec{Path: p, Type: "link", Mode: "0777", Owner: "root", Group: "root", Target: a["target"]}
			}
			host[p] = e
		}
	}
	return false
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// Each file resource that doesn't convert says why, and each that does
// writes the step it should.
func TestFileCases(t *testing.T) {
	const init = "a/manifests/init.pp"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string // a line of the summary
		hcl   string // and of the circuit, when it converts; with a -, text it mustn't hold
	}{
		{"content", map[string]string{init: "class a {\n  file { '/srv/a': ensure => directory }\n  file { '/srv/a/f': content => \"hi\\n\", owner => 'app', group => 'app', mode => '640' }\n}\n"},
			"step file_srv_a_f", `mode    = "0640"`},
		{"a directory with a bad mode under a nested file", map[string]string{init: "class a {\n  file { '/srv/app/d': ensure => directory, mode => 'u=rwx' }\n  file { '/srv/app/d/e/f': content => 'x', mode => '0600' }\n}\n"},
			"step file_srv_app_d_e_f", parentNote},
		{"no parent note when the parent is in the catalog", map[string]string{init: "class a {\n  file { '/srv/a': ensure => directory, mode => '0750' }\n  file { '/srv/a/f': content => 'x', mode => '0600' }\n}\n"},
			"step file_srv_a_f", "-" + parentNote},
		{"parent note", map[string]string{init: "class a {\n  file { '/srv/a/f': content => 'x', mode => '0600' }\n}\n"},
			"note File[/srv/a/f] " + parentNote, ""},
		{"parent note when the parent stays for review", map[string]string{init: "class a {\n  file { '/srv/a': ensure => directory, recurse => true }\n  file { '/srv/a/f': content => 'x', mode => '0600' }\n}\n"},
			"note File[/srv/a/f] " + parentNote, ""},
		{"parent note when the parent is absent", map[string]string{init: "class a {\n  file { '/srv/a': ensure => absent }\n  file { '/srv/a/f': content => 'x', mode => '0600' }\n}\n"},
			"note File[/srv/a/f] " + parentNote, ""},
		{"parent note when the parent is a link", map[string]string{init: "class a {\n  file { '/srv/a': ensure => link, target => '/opt/a' }\n  file { '/srv/a/f': content => 'x', mode => '0600' }\n}\n"},
			"note File[/srv/a/f] " + parentNote, ""},
		{"parent note when the parent's title isn't its path", map[string]string{init: "class a {\n  file { '/srv/a': ensure => directory, path => '/other/x' }\n  file { '/srv/a/f': content => 'x', mode => '0600' }\n}\n"},
			"note File[/srv/a/f] " + parentNote, ""},
		{"no parent note when the parent's path is", map[string]string{init: "class a {\n  file { 'appdir': ensure => directory, path => '/srv/a', mode => '0750' }\n  file { '/srv/a/f': content => 'x', mode => '0600' }\n}\n"},
			"step file_srv_a_f", "-" + parentNote},
		{"content with NUL", map[string]string{init: "class a {\n  file { '/x': content => \"a\\u0000b\" }\n}\n"},
			"has content with a control character other than tab, newline or carriage return", ""},
		{"source with NUL", map[string]string{init: "class a {\n  file { '/x': source => 'puppet:///modules/a/bin' }\n}\n", "a/files/bin": "a\x00b\n"},
			"has the source modules/a/files/bin, with a control character", ""},
		{"source with tabs and CRLF", map[string]string{init: "class a {\n  file { '/etc/x': source => 'puppet:///modules/a/t', mode => '0644' }\n}\n", "a/files/t": "a\tb\r\n"},
			"step file_etc_x", `content = file("${path.module}/files/a/t")`},
		{"validate with a form feed", map[string]string{init: "class a {\n  file { '/x': content => 'x', validate_cmd => \"/bin/check\\u000C %\" }\n}\n"},
			"has a validate_cmd with a control character", ""},
		{"validate with NUL", map[string]string{init: "class a {\n  file { '/x': content => 'x', validate_cmd => \"/bin/check\\u0000 %\" }\n}\n"},
			"has a validate_cmd with a control character", ""},
		{"directory mode searches", map[string]string{init: "class a {\n  file { '/srv': ensure => directory, mode => '0604' }\n}\n"},
			"step file_srv", `mode = "0705"`},
		{"validate", map[string]string{init: "class a {\n  file { '/etc/sudoers.d/x': content => 'x', mode => '0440', validate_cmd => '/usr/sbin/visudo -cf %' }\n}\n"},
			"step file_etc_sudoers_d_x", `validate = "/usr/sbin/visudo -cf %s"`},
		{"source", map[string]string{init: "class a {\n  file { '/etc/motd': source => 'puppet:///modules/a/sub/motd', mode => '0644' }\n}\n", "a/files/sub/motd": "${x} hi\n"},
			"step file_etc_motd", `content = file("${path.module}/files/a/sub/motd")`},
		{"link", map[string]string{init: "class a {\n  file { '/etc/l': ensure => link, target => '/etc/motd' }\n}\n"},
			"note File[/etc/l] Puppet replaces a regular file at the path with the link", `target = "/etc/motd"`},
		{"absent", map[string]string{init: "class a {\n  file { '/etc/old': ensure => absent }\n}\n"},
			"note File[/etc/old] Puppet removes a link at the path", `state = "absent"`},
		{"relative path", map[string]string{init: "class a {\n  file { 'etc/x': content => 'x' }\n}\n"},
			`review File[etc/x] modules/a/manifests/init.pp:2 has the path "etc/x", which isn't absolute and clean, as a step's path must be`, ""},
		{"trailing slash", map[string]string{init: "class a {\n  file { '/srv/x/': ensure => directory }\n}\n"},
			`has the path "/srv/x/", which isn't absolute and clean`, ""},
		{"path not text", map[string]string{init: "class a {\n  file { 'x': path => ['/a'], content => 'x' }\n}\n"},
			"sets path to something other than text", ""},
		{"other ensure", map[string]string{init: "class a {\n  file { '/x': ensure => '/target' }\n}\n"},
			"has ensure => /target, which the converter doesn't convert", ""},
		{"present without content", map[string]string{init: "class a {\n  file { '/x': ensure => present, mode => '0600' }\n}\n"},
			"has ensure => present and no content or source, so Puppet keeps what's in a file already there", ""},
		{"no ensure or content", map[string]string{init: "class a {\n  file { '/x': mode => '0600' }\n}\n"},
			"sets no ensure, content or source", ""},
		{"content not text", map[string]string{init: "class a {\n  file { '/x': content => 1 }\n}\n"},
			"sets content to something other than text", ""},
		{"content not NFC", map[string]string{init: "class a {\n  file { '/x': content => \"cafe\u0301\" }\n}\n"},
			"has content with text that isn't in Unicode NFC", ""},
		{"content secret", map[string]string{init: "class a {\n  file { '/x': content => 'password = hunter22' }\n}\n"},
			"sets content to a value that holds a secret, which isn't shown", ""},
		{"content template", map[string]string{init: "class a {\n  file { '/x': content => template('a/x.erb', 'a/y.erb') }\n}\n"},
			"sets content to a value that renders 2 templates with one template(), which joins them", ""},
		{"replace", map[string]string{init: "class a {\n  file { '/x': content => 'x', replace => false }\n}\n"},
			"sets replace, which the converter doesn't convert", ""},
		{"symbolic mode", map[string]string{init: "class a {\n  file { '/x': content => 'x', mode => 'u=rw' }\n}\n"},
			"gives mode something other than three or four octal digits", ""},
		{"numeric mode", map[string]string{init: "class a {\n  file { '/x': content => 'x', mode => 0644 }\n}\n"},
			"gives mode something other than three or four octal digits", ""},
		{"empty owner", map[string]string{init: "class a {\n  file { '/x': content => 'x', owner => '' }\n}\n"},
			"gives owner an empty name", ""},
		{"numeric owner", map[string]string{init: "class a {\n  file { '/x': content => 'x', owner => 0 }\n}\n"},
			"gives owner something other than a name", ""},
		{"validate without %", map[string]string{init: "class a {\n  file { '/x': content => 'x', validate_cmd => '/bin/true' }\n}\n"},
			"has a validate_cmd with no %", ""},
		{"validate with shell syntax", map[string]string{init: "class a {\n  file { '/x': content => 'x', validate_cmd => '/bin/cat % | /bin/grep x' }\n}\n"},
			"has a validate_cmd with quotes or shell syntax", ""},
		{"validate with quotes", map[string]string{init: "class a {\n  file { '/x': content => 'x', validate_cmd => \"/bin/grep 'a b' %\" }\n}\n"},
			"has a validate_cmd with quotes or shell syntax", ""},
		{"link without target", map[string]string{init: "class a {\n  file { '/x': ensure => link }\n}\n"},
			"has ensure => link and no target", ""},
		{"link with owner", map[string]string{init: "class a {\n  file { '/x': ensure => link, target => '/y', owner => 'a' }\n}\n"},
			"sets owner, which the converter doesn't convert", ""},
		{"absent with force", map[string]string{init: "class a {\n  file { '/x': ensure => absent, force => true }\n}\n"},
			"sets force, which the converter doesn't convert", ""},
		{"directory recurse", map[string]string{init: "class a {\n  file { '/x': ensure => directory, recurse => true }\n}\n"},
			"sets recurse, which the converter doesn't convert", ""},
		{"several sources", map[string]string{init: "class a {\n  file { '/x': source => ['puppet:///modules/a/x', 'puppet:///modules/a/y'] }\n}\n"},
			"gives source something other than one file's URL", ""},
		{"source elsewhere", map[string]string{init: "class a {\n  file { '/x': source => '/etc/motd' }\n}\n"},
			`has the source "/etc/motd", where only puppet:///modules/MODULE/PATH converts`, ""},
		{"source with a server", map[string]string{init: "class a {\n  file { '/x': source => 'puppet://srv/modules/a/x' }\n}\n"},
			"where only puppet:///modules/MODULE/PATH converts", ""},
		{"source up", map[string]string{init: "class a {\n  file { '/x': source => 'puppet:///modules/a/../manifests/init.pp' }\n}\n"},
			"which isn't a plain path in a module's files/", ""},
		{"source backslash", map[string]string{init: "class a {\n  file { '/x': source => 'puppet:///modules/a/..\\\\x' }\n}\n"},
			"which isn't a plain path in a module's files/", ""},
		{"source no module", map[string]string{init: "class a {\n  file { '/x': source => 'puppet:///modules/b/x' }\n}\n"},
			"and b isn't a module on the modulepath", ""},
		{"source missing", map[string]string{init: "class a {\n  file { '/x': source => 'puppet:///modules/a/x' }\n}\n"},
			"has the source modules/a/files/x, which isn't a file the converter can read", ""},
		{"source wrong case", map[string]string{init: "class a {\n  file { '/x': source => 'puppet:///modules/a/motd' }\n}\n", "a/files/Motd": "x"},
			"has the source modules/a/files/motd, which isn't a file the converter can read in the module's files/ by that exact name", ""},
		{"source a directory", map[string]string{init: "class a {\n  file { '/x': source => 'puppet:///modules/a/d' }\n}\n", "a/files/d/x": "x"},
			"has the source modules/a/files/d, which isn't a file the converter can read", ""},
		{"source secret", map[string]string{init: "class a {\n  file { '/x': source => 'puppet:///modules/a/key' }\n}\n", "a/files/key": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"},
			"which looks like it holds a secret", ""},
		{"source binary", map[string]string{init: "class a {\n  file { '/x': source => 'puppet:///modules/a/bin' }\n}\n", "a/files/bin": "\xff\xfe"},
			"which isn't UTF-8 text", ""},
		{"source not NFC", map[string]string{init: "class a {\n  file { '/x': source => 'puppet:///modules/a/t' }\n}\n", "a/files/t": "cafe\u0301"},
			"with text that isn't in Unicode NFC", ""},
		{"source too large", map[string]string{init: "class a {\n  file { '/x': source => 'puppet:///modules/a/big' }\n}\n", "a/files/big": strings.Repeat("x", maxSource+1)},
			"which is larger than 1048576 bytes", ""},
		{"source and content", map[string]string{init: "class a {\n  file { '/x': content => 'x', source => 'puppet:///modules/a/x' }\n}\n", "a/files/x": "x"},
			"sets both content and source, where a file step takes one", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := summary(t, c.files)
			if !strings.Contains(got, c.want) {
				t.Errorf("got:\n%s", got)
			}
			if c.hcl == "" {
				return
			}
			dir := t.TempDir()
			for p, src := range c.files {
				full := path.Join(dir, "modules", p)
				if err := os.MkdirAll(path.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res, err := ConvertClass(dir, "a")
			if err != nil {
				t.Fatal(err)
			}
			if no, ok := strings.CutPrefix(c.hcl, "-"); ok == strings.Contains(string(res.HCL), no) {
				t.Errorf("no %q in:\n%s", c.hcl, res.HCL)
			}
			for p, b := range res.Files {
				if src := c.files[strings.Replace(strings.TrimPrefix(p, "files/"), "/", "/files/", 1)]; string(b) != src {
					t.Errorf("%s holds %q", p, b)
				}
			}
		})
	}
}

// A source that's a link out of the module's files/ is refused, even to a
// file in the control repo, and so is a files/ that's a link; a link
// within files/ is read.
func TestFileSourceLink(t *testing.T) {
	dir := t.TempDir()
	m := path.Join(dir, "modules", "a")
	for p, s := range map[string]string{"manifests/init.pp": "class a {\n  file { '/x': source => 'puppet:///modules/a/out' }\n  file { '/y': source => 'puppet:///modules/a/in' }\n}\n", "files/real": "real\n", "secret.txt": "not for the circuit\n"} {
		if err := os.MkdirAll(path.Dir(path.Join(m, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path.Join(m, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../secret.txt", path.Join(m, "files", "out")); err != nil {
		t.Skip(err)
	}
	if err := os.Symlink("real", path.Join(m, "files", "in")); err != nil {
		t.Fatal(err)
	}
	// Module b's files/ is a, within the control repo but out of b.
	b := path.Join(dir, "modules", "b")
	if err := os.MkdirAll(path.Join(b, "manifests"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../a/files", path.Join(b, "files")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path.Join(b, "manifests", "init.pp"), []byte("class b {\n  file { '/z': source => 'puppet:///modules/b/real' }\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := ConvertClass(dir, "b"); err != nil || len(res.Review) != 1 || res.Review[0].Reason != "has the source modules/b/files/real, which is a link out of the module's files/" {
		t.Errorf("%+v, %v", res.Review, err)
	}
	res, err := ConvertClass(dir, "a")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) != 1 || res.Review[0].Reason != "has the source modules/a/files/out, which is a link out of the module's files/" {
		t.Errorf("%+v", res.Review)
	}
	if len(res.Files) != 1 || string(res.Files["files/a/in"]) != "real\n" {
		t.Errorf("%q", res.Files)
	}
}
