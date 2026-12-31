// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package hostdata

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"
)

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoadLayers(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{
		HierarchyFile:      "hierarchy:\n  - hosts/{host}.yaml\n  - groups/{group}.yaml\n  - env/{env}.yaml\n  - common.yaml\n",
		"common.yaml":      "ntp_servers: [0.pool.ntp.org]\nlog_level: info\nmotd: welcome\n",
		"env/prod.yaml":    "log_level: warn\n",
		"groups/web.yaml":  "nginx_workers: 4\nmotd: web server\n",
		"groups/eu.yaml":   "ntp_servers: [ntp.eu.example]\nmotd: eu server\n",
		"hosts/web1.yaml":  "nginx_workers: 8\n",
		"hosts/other.yaml": "log_level: debug\n",
	})
	res, err := Load(dir, map[string][]string{"host": {"web1"}, "group": {"web", "eu"}, "env": {"prod"}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"nginx_workers": "hosts/web1.yaml",
		"motd":          "groups/web.yaml", // web comes before eu
		"ntp_servers":   "groups/eu.yaml",
		"log_level":     "env/prod.yaml",
	}
	for k, from := range want {
		if res.From[k] != from {
			t.Errorf("%s came from %q, want %q", k, res.From[k], from)
		}
	}
	if v := res.Values["nginx_workers"]; !v.RawEquals(cty.NumberIntVal(8)) {
		t.Errorf("nginx_workers = %#v", v)
	}
	if v := res.Values["ntp_servers"]; v.LengthInt() != 1 || v.Index(cty.NumberIntVal(0)).AsString() != "ntp.eu.example" {
		t.Errorf("ntp_servers = %#v", v)
	}
}

func TestLoadRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		vars  map[string][]string
		want  string
	}{
		"no hierarchy":  {map[string]string{"common.yaml": "a: 1\n"}, nil, "hierarchy.yaml"},
		"unknown var":   {map[string]string{HierarchyFile: "hierarchy: [\"hosts/{hostname}.yaml\"]\n"}, map[string][]string{"host": {"web1"}}, "{hostname}"},
		"path escape":   {map[string]string{HierarchyFile: "hierarchy: [\"hosts/{host}.yaml\"]\n"}, map[string][]string{"host": {"../../etc/passwd"}}, "letters, digits"},
		"dot":           {map[string]string{HierarchyFile: "hierarchy: [\"sub/{x}/c.yaml\"]\n"}, map[string][]string{"x": {"."}}, "not . or .."},
		"dot dot":       {map[string]string{HierarchyFile: "hierarchy: [\"sub/{x}/c.yaml\"]\n"}, map[string][]string{"x": {".."}}, "not . or .."},
		"leaves dir":    {map[string]string{HierarchyFile: "hierarchy: [../outside.yaml]\n"}, nil, "leaves the data directory"},
		"sops":          {map[string]string{HierarchyFile: "hierarchy: [common.yaml]\n", "common.yaml": "password: ENC[x]\nsops:\n  version: 3.9.0\n"}, nil, "conn3x_hostdata"},
		"not a mapping": {map[string]string{HierarchyFile: "hierarchy: [common.yaml]\n", "common.yaml": "- a\n- b\n"}, nil, "mapping"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, tc.files)
			_, err := Load(dir, tc.vars)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// An ephemeral reader decrypts a SOPS layer, and its values take their
// place in the hierarchy: a host's layer still wins over the shared one.
func TestLoadDecrypting(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{
		HierarchyFile:      "hierarchy: [\"hosts/{host}.yaml\", common.sops.yaml]\n",
		"hosts/web1.yaml":  "db.password: from-the-host-layer\n",
		"common.sops.yaml": "db:\n  password: ENC[x]\napi_token: ENC[y]\nsops:\n  version: 3.9.0\n",
	})
	decrypt := func(path string) (map[string]string, error) {
		if !strings.HasSuffix(path, "common.sops.yaml") {
			t.Errorf("decrypted %s", path)
		}
		return map[string]string{"db.password": "shared", "api_token": "t0ken"}, nil
	}
	res, err := LoadDecrypting(dir, map[string][]string{"host": {"web1"}}, decrypt)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Values["db.password"].AsString(); got != "from-the-host-layer" || res.From["db.password"] != "hosts/web1.yaml" {
		t.Errorf("db.password = %q from %s", got, res.From["db.password"])
	}
	if got := res.Values["api_token"].AsString(); got != "t0ken" || res.From["api_token"] != "common.sops.yaml" {
		t.Errorf("api_token = %q from %s", got, res.From["api_token"])
	}
}

// lookup_options asks for a merge per key, as Hiera's does (#1638): unique
// builds one list across the layers, highest priority first, without
// duplicates, so a host adds one NTP server to common.yaml's; hash combines
// maps, the higher layer winning a key. from lists every file merged, and
// lookup_options itself isn't returned.
func TestLoadLookupOptions(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{
		HierarchyFile:     "hierarchy:\n  - hosts/{host}.yaml\n  - common.yaml\n",
		"common.yaml":     "lookup_options:\n  ntp_servers:\n    merge: unique\n  users:\n    merge:\n      strategy: hash\n  motd:\n    merge: first\nntp_servers: [0.pool.ntp.org, 1.pool.ntp.org]\nusers:\n  alice: admin\n  bob: dev\nmotd: welcome\n",
		"hosts/web1.yaml": "ntp_servers: [ntp.local, 1.pool.ntp.org]\nusers:\n  bob: admin\n  carol: dev\nmotd: web\n",
	})
	res, err := Load(dir, map[string][]string{"host": {"web1"}})
	if err != nil {
		t.Fatal(err)
	}
	want := cty.TupleVal([]cty.Value{cty.StringVal("ntp.local"), cty.StringVal("1.pool.ntp.org"), cty.StringVal("0.pool.ntp.org")})
	if got := res.Values["ntp_servers"]; !got.RawEquals(want) {
		t.Errorf("ntp_servers = %#v", got)
	}
	users := res.Values["users"].AsValueMap()
	if len(users) != 3 || users["alice"].AsString() != "admin" || users["bob"].AsString() != "admin" || users["carol"].AsString() != "dev" {
		t.Errorf("users = %#v", users)
	}
	if got := res.Values["motd"].AsString(); got != "web" {
		t.Errorf("motd = %q", got)
	}
	if got := res.From["ntp_servers"]; got != "hosts/web1.yaml, common.yaml" {
		t.Errorf("from ntp_servers = %q", got)
	}
	if got := res.From["motd"]; got != "hosts/web1.yaml" {
		t.Errorf("from motd = %q", got)
	}
	if _, ok := res.Values["lookup_options"]; ok {
		t.Error("lookup_options was returned")
	}
	// A host's own lookup_options beats common.yaml's.
	write(t, dir, map[string]string{"hosts/web1.yaml": "lookup_options:\n  ntp_servers:\n    merge: first\nntp_servers: [ntp.local]\n"})
	if res, err := Load(dir, map[string][]string{"host": {"web1"}}); err != nil || res.Values["ntp_servers"].LengthInt() != 1 {
		t.Errorf("higher lookup_options: %v, %#v", err, res.Values["ntp_servers"])
	}

	for name, c := range map[string]struct{ host, want string }{
		"unique over a map": {"ntp_servers:\n  a: b\n", "hosts/web1.yaml: lookup_options in common.yaml merges ntp_servers with unique, which takes lists and single values, but this layer sets it to a map"},
		"hash over a list":  {"users: [x]\n", "hosts/web1.yaml: lookup_options in common.yaml merges users with hash, which takes maps"},
	} {
		write(t, dir, map[string]string{"hosts/web1.yaml": c.host})
		if _, err := Load(dir, map[string][]string{"host": {"web1"}}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for opts, want := range map[string]string{
		"ntp_servers:\n    merge: concat\n":                                           `merge "concat" isn't first, unique, hash or deep`,
		"ntp_servers:\n    merge:\n      strategy: deep\n      knockout_prefix: --\n": "merge option knockout_prefix isn't supported",
		"ntp_servers: unique\n":                                                       "must be a mapping with merge",
	} {
		write(t, dir, map[string]string{"hosts/web1.yaml": "lookup_options:\n  " + opts})
		if _, err := Load(dir, map[string][]string{"host": {"web1"}}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", opts, err)
		}
	}
}

// deep merges maps all the way down, as Puppet's deep merge does: lists
// combine lowest priority first without duplicates, not flattened, and a
// scalar, or a value of another kind, comes from the higher layer (#1638).
func TestLoadLookupOptionsDeep(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{
		HierarchyFile:     "hierarchy:\n  - hosts/{host}.yaml\n  - common.yaml\n",
		"common.yaml":     "lookup_options:\n  app:\n    merge: deep\napp:\n  port: 80\n  tls: {enabled: false, ciphers: [a, b]}\n  admins: [alice]\n  mode: list\n",
		"hosts/web1.yaml": "app:\n  port: 8080\n  tls: {enabled: true, ciphers: [b, c]}\n  admins: [bob, [nested]]\n  mode: {kind: map}\n",
	})
	res, err := Load(dir, map[string][]string{"host": {"web1"}})
	if err != nil {
		t.Fatal(err)
	}
	app := res.Values["app"]
	if got := app.GetAttr("port"); !got.RawEquals(cty.NumberIntVal(8080)) {
		t.Errorf("port = %#v", got)
	}
	tls := app.GetAttr("tls")
	if got := tls.GetAttr("enabled"); got != cty.True {
		t.Errorf("tls.enabled = %#v", got)
	}
	if got, want := tls.GetAttr("ciphers"), cty.TupleVal([]cty.Value{cty.StringVal("a"), cty.StringVal("b"), cty.StringVal("c")}); !got.RawEquals(want) {
		t.Errorf("tls.ciphers = %#v", got)
	}
	want := cty.TupleVal([]cty.Value{cty.StringVal("alice"), cty.StringVal("bob"), cty.TupleVal([]cty.Value{cty.StringVal("nested")})})
	if got := app.GetAttr("admins"); !got.RawEquals(want) {
		t.Errorf("admins = %#v", got)
	}
	if got := app.GetAttr("mode"); !got.Type().IsObjectType() {
		t.Errorf("mode = %#v, want the host's map", got)
	}
	if got := res.From["app"]; got != "hosts/web1.yaml, common.yaml" {
		t.Errorf("from = %q", got)
	}
}
