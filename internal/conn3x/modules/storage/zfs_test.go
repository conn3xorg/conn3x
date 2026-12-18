// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package storage

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

// zfsReplies answers each command with the next result, and keeps them.
type zfsReplies struct {
	res []ssh.Result
	ran []string
}

func (z *zfsReplies) Run(_ context.Context, cmd string, _ []byte) (ssh.Result, error) {
	z.ran = append(z.ran, unwrap(cmd))
	if len(z.res) == 0 {
		return ssh.Result{ExitCode: 99, Stderr: []byte("no more replies")}, nil
	}
	r := z.res[0]
	z.res = z.res[1:]
	return r, nil
}

func TestDatasetValidate(t *testing.T) {
	ok := Dataset{Name: "tank/data", Properties: map[string]string{"compression": "lz4", "com.example:owner": "ops team", "quota": "10G"}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"tank/a/b-c", "Tank_1/x.y:z", "tank/x-"} {
		if err := (Dataset{Name: n}).Validate(); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range []string{"", "tank", "-tank/x", "tank/-x", "tank/x@snap", "tank/x#mark", "tank/x y", "tank/x\ny", "tank/x\x00", "tank//x", "tank/x/", "1tank/x", "tank/..", "tank/.", "tank/x\t", "tank/x%y", "tank/x'y", "tank/x;rm", strings.Repeat("a", 250) + "/abcdef"} {
		if err := (Dataset{Name: n}).Validate(); err == nil {
			t.Errorf("name %q passed", n)
		}
	}
	for k, v := range map[string]string{
		"Compression": "lz4", "-o:x": "1", "x y": "1", "a=b": "1", "no.colon": "1", "com.example:Owner": "1", "userquota@bob": "1", strings.Repeat("a:", 129): "1",
		"compression": "", "atime": "off\non", "com.example:x": "a\x00b", "com.example:y": "a\rb", "com.example:z": strings.Repeat("v", 8193),
	} {
		if err := (Dataset{Name: "tank/x", Properties: map[string]string{k: v}}).Validate(); err == nil {
			t.Errorf("property %q = %q passed", k, v)
		}
	}
	for name, d := range map[string]Dataset{
		"volsize on a file system":   {Name: "tank/x", Volsize: "1G"},
		"a volume with no size":      {Name: "tank/x", Type: ZFSVolume},
		"a volume of nothing":        {Name: "tank/x", Type: ZFSVolume, Volsize: "0"},
		"a size that isn't one":      {Name: "tank/x", Type: ZFSVolume, Volsize: "big"},
		"a size too big":             {Name: "tank/x", Type: ZFSVolume, Volsize: "99999999999E"},
		"an unknown type":            {Name: "tank/x", Type: "snapshot"},
		"volsize in properties":      {Name: "tank/x", Type: ZFSVolume, Volsize: "1G", Properties: map[string]string{"volsize": "2G"}},
		"a prompt":                   {Name: "tank/x", Properties: map[string]string{"encryption": "on", "keyformat": "passphrase", "keylocation": "prompt"}},
		"a relative key file":        {Name: "tank/x", Properties: map[string]string{"encryption": "on", "keyformat": "raw", "keylocation": "file://key"}},
		"a key over https":           {Name: "tank/x", Properties: map[string]string{"encryption": "on", "keyformat": "raw", "keylocation": "https://example.com/k"}},
		"encryption with no key":     {Name: "tank/x", Properties: map[string]string{"encryption": "aes-256-gcm", "keyformat": "raw"}},
		"encryption with no format":  {Name: "tank/x", Properties: map[string]string{"encryption": "on", "keylocation": "file:///root/k"}},
		"a new root under a key":     {Name: "tank/x", Properties: map[string]string{"keyformat": "passphrase"}},
		"a prompt on its own":        {Name: "tank/x", Properties: map[string]string{"keylocation": "prompt"}},
		"a key file with a space in": {Name: "tank/x", Properties: map[string]string{"encryption": "on", "keyformat": "raw", "keylocation": "file:///root/my key"}},
	} {
		if err := d.Validate(); err == nil {
			t.Errorf("%s passed", name)
		}
	}
	for name, d := range map[string]Dataset{
		"a volume":           {Name: "tank/vm/disk", Type: ZFSVolume, Volsize: "32G"},
		"a key in a file":    {Name: "tank/x", Properties: map[string]string{"encryption": "on", "keyformat": "raw", "keylocation": "file:///root/k"}},
		"encryption off":     {Name: "tank/x", Properties: map[string]string{"encryption": "off"}},
		"a value with a tab": {Name: "tank/x", Properties: map[string]string{"com.example:note": "a\tb c"}},
	} {
		if err := d.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestZFSBytes(t *testing.T) {
	for in, want := range map[string]uint64{"512": 512, "1K": 1024, "1k": 1024, "1M": 1 << 20, "1MiB": 1 << 20, "1MB": 1 << 20, "1.5G": 3 << 29, "2T": 2 << 40, "10B": 10, "16E": 0} {
		got, ok := zfsBytes(in)
		if want == 0 {
			if ok {
				t.Errorf("%s: %d passed", in, got)
			}
			continue
		}
		if !ok || got != want {
			t.Errorf("%s: %d %v, want %d", in, got, ok, want)
		}
	}
}

const zfsGetOut = "type\tfilesystem\t-\n" +
	"compression\tlz4\tinherited from tank\n" +
	"recordsize\t131072\tdefault\n" +
	"atime\toff\tlocal\n" +
	"quota\t0\tdefault\n" +
	"mountpoint\t/srv/my share\tlocal\n" +
	"checksum\ton\treceived\n" +
	"casesensitivity\tsensitive\t-\n" +
	"encryption\taes-256-gcm\t-\n" +
	"com.example:note\ttabs\there and  spaces\tlocal\n" +
	"com.example:team\tops\tinherited from tank/share\n"

func TestParseZFSGet(t *testing.T) {
	a, err := parseZFSGet("tank/share/x", zfsGetOut)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]ZFSProp{
		"compression":      {"lz4", "inherited from tank"},
		"mountpoint":       {"/srv/my share", "local"},
		"com.example:note": {"tabs\there and  spaces", "local"},
		"com.example:team": {"ops", "inherited from tank/share"},
		"checksum":         {"on", "received"},
	} {
		if a.Props[k] != want {
			t.Errorf("%s: %+v, want %+v", k, a.Props[k], want)
		}
	}
	if !a.Exists || a.Type != ZFSFilesystem {
		t.Errorf("%+v", a)
	}
	for name, out := range map[string]string{
		"nothing":            "",
		"no tab":             "type filesystem -\n",
		"one tab":            "type\tfilesystem\n" + zfsGetOut,
		"an unknown source":  zfsGetOut + "atime\ton\tsomewhere\n",
		"a bad inheritance":  zfsGetOut + "xattr\tsa\tinherited from \n",
		"a property twice":   zfsGetOut + "atime\ton\tlocal\n",
		"a bad name":         zfsGetOut + "Atime\ton\tlocal\n",
		"no type":            strings.Replace(zfsGetOut, "type\tfilesystem\t-\n", "", 1),
		"a snapshot":         strings.Replace(zfsGetOut, "type\tfilesystem", "type\tsnapshot", 1),
		"a blank line":       "type\tfilesystem\t-\n\natime\ton\tlocal\n",
		"an error on stdout": "cannot open 'tank/x': dataset does not exist\n",
	} {
		if _, err := parseZFSGet("tank/x", out); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestDatasetDrift(t *testing.T) {
	a, err := parseZFSGet("tank/share/x", zfsGetOut)
	if err != nil {
		t.Fatal(err)
	}
	check := func(props map[string]string, set, fixed []string) {
		t.Helper()
		s, f := Dataset{Name: "tank/share/x", Properties: props}.drift(a)
		if !slices.Equal(s, set) || !slices.Equal(f, fixed) {
			t.Errorf("%v: set %v fixed %v, want %v %v", props, s, f, set, fixed)
		}
	}
	// Inherited or default is drift even with the same value.
	check(map[string]string{"compression": "lz4", "recordsize": "128K", "com.example:team": "ops"}, []string{"com.example:team", "compression", "recordsize"}, nil)
	// Local and received are set; sizes and none compare as zfs -p prints.
	check(map[string]string{"atime": "off", "checksum": "on", "mountpoint": "/srv/my share", "com.example:note": "tabs\there and  spaces"}, nil, nil)
	check(map[string]string{"atime": "on", "com.example:other": "x"}, []string{"atime", "com.example:other"}, nil)
	// Create-only properties compare by value, whatever the source.
	check(map[string]string{"casesensitivity": "sensitive", "encryption": "on"}, nil, nil)
	check(map[string]string{"casesensitivity": "insensitive", "utf8only": "on", "encryption": "off"}, nil, []string{"casesensitivity", "encryption", "utf8only"})
	// A property the step doesn't name is never compared.
	if !(Dataset{Name: "tank/share/x", Properties: map[string]string{"atime": "off"}}).InSync(a) {
		t.Error("a dataset with what the step sets is out of sync")
	}
	if !zfsSame("quota", "none", "0") || !zfsSame("recordsize", "1M", "1048576") || zfsSame("recordsize", "1M", "131072") || zfsSame("compression", "none", "off") || zfsSame("compression", "on", "lz4") {
		t.Error("zfsSame")
	}
}

func TestDatasetScripts(t *testing.T) {
	d := Dataset{Name: "tank/vm/disk", Type: ZFSVolume, Volsize: "32G", Properties: map[string]string{"volblocksize": "16K", "com.example:note": "it's $(here)"}}
	want := `zfs create -V '32G' -o 'com.example:note=it'\''s $(here)' -o 'volblocksize=16K' -- 'tank/vm/disk'`
	if got := d.createScript(); got != want {
		t.Errorf("create:\n%s\nwant\n%s", got, want)
	}
	a := DatasetActual{Exists: true, Type: ZFSVolume, Props: map[string]ZFSProp{"volsize": {"17179869184", "local"}, "volblocksize": {"16384", "-"}, "com.example:note": {"old", "local"}}}
	got, err := d.setScript(a)
	if err != nil {
		t.Fatal(err)
	}
	if got != `zfs set 'volsize=32G' 'tank/vm/disk' &&`+"\n"+`zfs set 'com.example:note=it'\''s $(here)' 'tank/vm/disk'` || strings.Contains(got, "--") {
		t.Errorf("set:\n%s", got)
	}
	a.Props["volsize"] = ZFSProp{"68719476736", "local"}
	if _, err := d.setScript(a); err == nil || !strings.Contains(err.Error(), "Shrinking a volume") {
		t.Errorf("a shrink: %v", err)
	}
	a.Props["volsize"] = ZFSProp{"34359738368", "local"}
	a.Props["volblocksize"] = ZFSProp{"8192", "-"}
	if _, err := d.setScript(a); err == nil || !strings.Contains(err.Error(), "volblocksize=8192, not 16K") || !strings.Contains(err.Error(), "only when it makes the dataset") {
		t.Errorf("a create-only change: %v", err)
	}
	a.Type = ZFSFilesystem
	if _, err := d.setScript(a); err == nil || !strings.Contains(err.Error(), "is a filesystem, not a volume") {
		t.Errorf("another type: %v", err)
	}
}

// Only zfs's own words for a missing dataset read as absent; every other
// failure fails the read, and so nothing is made.
func TestReadDatasetFailsClosed(t *testing.T) {
	d := Dataset{Name: "tank/data"}
	absent := "cannot open 'tank/data': dataset does not exist\n"
	z := &zfsReplies{res: []ssh.Result{{ExitCode: 1, Stderr: []byte(absent)}}}
	if a, err := ReadDataset(ctx, z, d); err != nil || a.Exists {
		t.Fatalf("absent: %+v %v", a, err)
	}
	if !strings.Contains(z.ran[0], "zfs get -H -p -o property,value,source all -- 'tank/data'") || !strings.Contains(z.ran[0], "LC_ALL=C") {
		t.Errorf("ran %s", z.ran[0])
	}
	for name, r := range map[string]ssh.Result{
		"another dataset":    {ExitCode: 1, Stderr: []byte("cannot open 'tank/other': dataset does not exist\n")},
		"more said":          {ExitCode: 1, Stderr: []byte(absent + "and something else\n")},
		"another exit":       {ExitCode: 2, Stderr: []byte(absent)},
		"output with it":     {ExitCode: 1, Stdout: []byte("type\tfilesystem\t-\n"), Stderr: []byte(absent)},
		"no module":          {ExitCode: 1, Stderr: []byte("The ZFS modules are not loaded.\nTry running '/sbin/modprobe zfs' as root to load them.\n")},
		"no zfs":             {ExitCode: 1, Stderr: []byte("zfs isn't installed; add a package step\n")},
		"permission":         {ExitCode: 1, Stderr: []byte("cannot open 'tank/data': permission denied\n")},
		"silence":            {ExitCode: 1},
		"garbage":            {Stdout: []byte("hello\n")},
		"empty":              {},
		"a translated error": {ExitCode: 1, Stderr: []byte("kann 'tank/data' nicht öffnen: Datensatz existiert nicht\n")},
	} {
		z := &zfsReplies{res: []ssh.Result{r}}
		if a, err := ReadDataset(ctx, z, d); err == nil {
			t.Errorf("%s: read %+v", name, a)
		}
		if err := ApplyDataset(ctx, &zfsReplies{res: []ssh.Result{r}}, d); err == nil {
			t.Errorf("%s: applied", name)
		}
	}
}

func TestDestroyDatasetNeedsForce(t *testing.T) {
	z := &zfsReplies{}
	if err := DestroyDataset(ctx, z, Dataset{Name: "tank/data"}); err != nil || len(z.ran) != 0 {
		t.Errorf("without force: %v, ran %v", err, z.ran)
	}
	z = &zfsReplies{res: []ssh.Result{{Stdout: []byte("type\tvolume\t-\nvolsize\t1024\tlocal\n")}}}
	if err := DestroyDataset(ctx, z, Dataset{Name: "tank/data", Force: true}); err == nil || len(z.ran) != 1 {
		t.Errorf("a volume where the step says filesystem: %v, ran %v", err, z.ran)
	}
}
