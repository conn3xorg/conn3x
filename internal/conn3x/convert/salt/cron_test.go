// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// converted is one step the converter wrote: its block, the arguments
// that evaluate without functions, and for a key = file(...), the file.
type converted struct {
	block, keyFile string
	args           map[string]cty.Value
}

var fileCall = regexp.MustCompile(`files/[^"]+`)

// convertedSteps converts sls, which must convert whole, and reads back
// its steps, and the record salt.gen.py made of it into want.
func convertedSteps(t *testing.T, sls, record string, want any) (convert.Result, []converted) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", record))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, want); err != nil {
		t.Fatal(err)
	}
	res, err := Convert(fixtures, sls)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Review) > 0 {
		t.Fatalf("review %v", res.Review)
	}
	f, diags := hclsyntax.ParseConfig(res.HCL, sls+".tf", hcl.InitialPos)
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	var out []converted
	for _, c := range f.Body.(*hclsyntax.Body).Blocks {
		for _, st := range c.Body.Blocks {
			if st.Type != "step" {
				continue
			}
			blk := st.Body.Blocks[0]
			s := converted{block: blk.Type, args: map[string]cty.Value{}}
			for k, a := range blk.Body.Attributes {
				if k == "key" {
					s.keyFile = fileCall.FindString(string(a.Expr.Range().SliceBytes(res.HCL)))
					continue
				}
				if s.args[k], diags = a.Expr.Value(nil); diags.HasErrors() {
					t.Fatal(diags)
				}
			}
			out = append(out, s)
		}
	}
	return res, out
}

func (s converted) str(k, def string) string {
	if v, ok := s.args[k]; ok {
		return v.AsString()
	}
	return def
}

// noteWith is the converter's note holding sub, or "".
func noteWith(res convert.Result, sub string) string {
	for _, n := range res.Notes {
		if strings.Contains(n.Reason, sub) {
			return n.Reason
		}
	}
	return ""
}

// The converted steps of cron.written run what Salt put in each user's
// crontab, which salt.gen.py read into cron.salt.json: the same schedule
// and command, as the same user. Each step's note names the marker Salt
// wrote above its line, so the line Salt left can be found and deleted.
func TestCronMatchesSalt(t *testing.T) {
	var want map[string][]string
	res, steps := convertedSteps(t, "cron.written", "cron.salt.json", &want)
	lines := 0
	for _, tab := range want {
		for _, l := range tab {
			if !strings.HasPrefix(l, "#") {
				lines++
			}
		}
	}
	if len(steps) != lines {
		t.Errorf("%d cron steps, Salt wrote %d lines", len(steps), lines)
	}
	for _, s := range steps {
		if s.block != "cron" {
			t.Fatalf("a %s step", s.block)
		}
		user, cmd := s.str("user", "root"), s.str("command", "")
		tab := want[user]
		i := 0
		for i < len(tab) && tab[i] != s.str("schedule", "")+" "+cmd {
			i++
		}
		if i == len(tab) {
			t.Errorf("%s: no line %q %q in %s's crontab: %q", s.str("name", ""), s.str("schedule", ""), cmd, user, tab)
			continue
		}
		_, id, _ := strings.Cut(tab[i-1], "SALT_CRON_IDENTIFIER:")
		note := noteWith(res, "/etc/cron.d/"+s.str("name", "")+",")
		if id != cmd && !strings.Contains(note, "SALT_CRON_IDENTIFIER:"+id+" ") || id == cmd && !strings.Contains(note, "marked with SALT_CRON_IDENTIFIER and this command") || !strings.Contains(note, " "+user+"'s crontab") {
			t.Errorf("%s: Salt marked the line %q, and the note says %q", s.str("name", ""), tab[i-1], note)
		}
	}
}
