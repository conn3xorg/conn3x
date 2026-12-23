// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package tls

import (
	"context"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

var ffdheNames = []string{"ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"}

func readTestdata(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/ffdhe/" + name + ".pem")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The testdata files are OpenSSL 3.5's `genpkey -genparam -algorithm DH
// -pkeyopt group:<name>` output, and custom2048.pem is `dhparam 2048`.
func TestFFDHEMatchesOpenSSL(t *testing.T) {
	for _, name := range ffdheNames {
		want := readTestdata(t, name)
		if got := ffdhePEM(name); got != want {
			t.Errorf("%s: Conn3x's PEM differs from OpenSSL's:\n%s\nwant:\n%s", name, got, want)
		}
		if got := ffdheGroup([]byte(want)); got != name {
			t.Errorf("OpenSSL's %s detected as %q", name, got)
		}
		if bits := ffdheP(name).BitLen(); "ffdhe"+strconv.Itoa(bits) != name {
			t.Errorf("%s prime has %d bits", name, bits)
		}
	}
}

func TestFFDHEGroupRejectsOtherParameters(t *testing.T) {
	enc := func(typ string, v any) string {
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
	}
	p := ffdheP("ffdhe2048")
	x942 := struct{ P, G, Q *big.Int }{p, big.NewInt(2), new(big.Int).Rsh(p, 1)}
	for name, tc := range map[string]struct {
		text, want string
	}{
		"custom file of the same size": {readTestdata(t, "custom2048"), ""},
		"p off by two":                 {enc("DH PARAMETERS", dhParameter{new(big.Int).Add(p, big.NewInt(2)), big.NewInt(2)}), ""},
		"right p, generator 5":         {enc("DH PARAMETERS", dhParameter{p, big.NewInt(5)}), ""},
		"right p, no generator":        {enc("DH PARAMETERS", struct{ P *big.Int }{p}), ""},
		"X9.42 with the group's p":     {enc("X9.42 DH PARAMETERS", x942), "ffdhe2048"},
		"empty":                        {"", ""},
		"garbage":                      {"not a DH parameter file\n", ""},
		"garbage in a PEM":             {"-----BEGIN DH PARAMETERS-----\nAAAA\n-----END DH PARAMETERS-----\n", ""},
	} {
		if got := ffdheGroup([]byte(tc.text)); got != tc.want {
			t.Errorf("%s: detected %q, want %q", name, got, tc.want)
		}
	}
}

// dhText is what ReadDHParams's script prints for a file: stat, then the
// first lines of openssl dhparam -text, then the PEM.
func dhText(stat string, bits int, pemText string) string {
	return stat + "\n    DH Parameters: (" + strconv.Itoa(bits) + " bit)\n    GROUP: ignored\n" + pemText
}

func TestReadDHParamsDetectsNamedGroups(t *testing.T) {
	ctx := context.Background()
	for _, name := range ffdheNames {
		bits := ffdheP(name).BitLen()
		got, err := ReadDHParams(ctx, &queue{res: []ssh.Result{out(dhText("644 root ssl", bits, readTestdata(t, name)))}}, "/dh.pem")
		want := DHParamsState{Exists: true, Size: bits, NamedGroup: name, Mode: "0644", Owner: "root", Group: "ssl"}
		if err != nil || got != want {
			t.Errorf("%s: got %+v, %v; want %+v", name, got, err, want)
		}
	}
	got, err := ReadDHParams(ctx, &queue{res: []ssh.Result{out(dhText("644 root ssl", 2048, readTestdata(t, "custom2048")))}}, "/dh.pem")
	if err != nil || got.Size != 2048 || got.NamedGroup != "" {
		t.Errorf("custom file: got %+v, %v", got, err)
	}
	// A file openssl can't read has no size line, so a stray PEM after it isn't trusted.
	got, err = ReadDHParams(ctx, &queue{res: []ssh.Result{out("600 root root\nnot DH\n" + readTestdata(t, "ffdhe2048"))}}, "/dh.pem")
	if err != nil || got.Size != 0 || got.NamedGroup != "" {
		t.Errorf("unparseable file: got %+v, %v", got, err)
	}
}

func TestDHParamsDriftRules(t *testing.T) {
	named := func(g string, bits int) DHParamsState {
		return DHParamsState{Exists: true, Size: bits, NamedGroup: g, Mode: "0644"}
	}
	for name, tc := range map[string]struct {
		want DHParams
		have DHParamsState
		ok   bool
	}{
		"group matches":                   {DHParams{NamedGroup: "ffdhe3072"}, named("ffdhe3072", 3072), true},
		"custom file of the group's size": {DHParams{NamedGroup: "ffdhe3072"}, named("", 3072), false},
		"another group":                   {DHParams{NamedGroup: "ffdhe3072"}, named("ffdhe4096", 4096), false},
		"missing file":                    {DHParams{NamedGroup: "ffdhe3072"}, DHParamsState{}, false},
		"size only, named file":           {DHParams{Size: 3072}, named("ffdhe3072", 3072), true},
		"size only, custom file":          {DHParams{Size: 3072}, named("", 3072), true},
		"size only, named file too small": {DHParams{Size: 3072}, named("ffdhe2048", 2048), false},
		"default size, ffdhe2048":         {DHParams{}, named("ffdhe2048", 2048), true},
	} {
		if got := tc.want.Matches(tc.have); got != tc.ok {
			t.Errorf("%s: Matches = %t, want %t", name, got, tc.ok)
		}
	}
}

func TestDHParamsValidateNamedGroup(t *testing.T) {
	for _, name := range ffdheNames {
		d := DHParams{Path: "/dh.pem", NamedGroup: name}
		if err := d.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if got := d.WithDefaults().Size; got != ffdheP(name).BitLen() {
			t.Errorf("%s: size %d", name, got)
		}
	}
	for _, tc := range []struct {
		d    DHParams
		want string
	}{
		{DHParams{Path: "/dh.pem", Size: 3072, NamedGroup: "ffdhe3072"}, "not both"},
		{DHParams{Path: "/dh.pem", Size: 2048, NamedGroup: "ffdhe2048"}, "not both"},
		{DHParams{Path: "/dh.pem", NamedGroup: "ffdhe1024"}, "must be one of"},
		{DHParams{Path: "/dh.pem", NamedGroup: "modp2048"}, "must be one of"},
	} {
		if err := tc.d.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v, want %q", tc.d, err, tc.want)
		}
	}
}

func TestApplyDHParamsNamedGroup(t *testing.T) {
	ctx := context.Background()
	group := readTestdata(t, "ffdhe3072")
	done := out(dhText("644 root ssl", 3072, group))
	for _, tc := range []struct {
		name    string
		initial ssh.Result
		write   bool
	}{
		{"missing written", out(""), true},
		{"same group kept", done, false},
		{"custom file of the same size replaced", out(dhText("644 root ssl", 3072, "custom")), true},
		{"other group replaced", out(dhText("644 root ssl", 2048, readTestdata(t, "ffdhe2048"))), true},
		{"broken replaced", out("600 root root\nnot DH params\n"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := &queue{res: []ssh.Result{tc.initial, {}, done}}
			d := DHParams{Path: "/etc/ssl/dh.pem", NamedGroup: "ffdhe3072", Mode: "0644", Group: "ssl"}
			if err := ApplyDHParams(ctx, q, d); err != nil {
				t.Fatal(err)
			}
			script := q.cmds[1]
			if strings.Contains(script, "openssl dhparam -out") || strings.Contains(script, "genpkey") {
				t.Errorf("named group generated parameters:\n%s", script)
			}
			// The guard re-quotes the script, so look for PEM lines, which have no quotes.
			lines := strings.Split(group, "\n")
			wrote := strings.Contains(script, lines[1]) && strings.Contains(script, lines[len(lines)-3])
			if wrote != tc.write {
				t.Errorf("wrote the group = %t, want %t:\n%s", wrote, tc.write, script)
			}
			if !tc.write && !strings.Contains(script, `cp -- "$p" "$tmp"`) {
				t.Errorf("kept file wasn't copied:\n%s", script)
			}
			if !strings.Contains(script, `mktemp "$(dirname -- "$p")/.conn3x.XXXXXX"`) || !strings.Contains(script, "chmod 0644") || !strings.Contains(script, "mv") {
				t.Errorf("write script lost the atomic replace:\n%s", script)
			}
		})
	}
	// Apply fails if the file read back isn't the group, even at the right size.
	q := &queue{res: []ssh.Result{out(""), {}, out(dhText("644 root ssl", 3072, "custom"))}}
	err := ApplyDHParams(ctx, q, DHParams{Path: "/etc/ssl/dh.pem", NamedGroup: "ffdhe3072"})
	if err == nil || !strings.Contains(err.Error(), "requested ffdhe3072 parameters") {
		t.Errorf("unverified write: %v", err)
	}
}

// Without named_group, an existing named-group file of the right size is kept.
func TestApplyDHParamsKeepsNamedFileForSize(t *testing.T) {
	have := out(dhText("644 root ssl", 2048, readTestdata(t, "ffdhe2048")))
	q := &queue{res: []ssh.Result{have, {}, have}}
	if err := ApplyDHParams(context.Background(), q, DHParams{Path: "/etc/ssl/dh.pem"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(q.cmds[1], `cp -- "$p" "$tmp"`) {
		t.Errorf("named-group file of the right size was regenerated:\n%s", q.cmds[1])
	}
}
