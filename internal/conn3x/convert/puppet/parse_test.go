// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package puppet

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/opentofu/opentofu/internal/conn3x/convert/puppet/pp"
)

// TestParseMatchesOpenVox holds the reader to puppet parser validate,
// which puppet.gen.sh records in parse.openvox.json: a manifest OpenVox
// refuses, such as one that writes $t { } for a type or a reference in a
// variable, the reader refuses too, at the same line, so it can never set
// defaults the converter misses.
func TestParseMatchesOpenVox(t *testing.T) {
	b, err := os.ReadFile("testdata/parse.openvox.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]json.RawMessage
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) < 3 {
		t.Fatalf("OpenVox recorded %d manifests", len(want))
	}
	for name, raw := range want {
		var refused struct{ Line int }
		if json.Unmarshal(raw, &refused) != nil {
			continue // "valid": the reader may still refuse what it doesn't take
		}
		src, err := os.ReadFile(filepath.Join("testdata/parse", name))
		if err != nil {
			t.Fatal(err)
		}
		f := pp.Read(name, string(src))
		found := false
		for _, r := range f.Refused {
			found = found || r.Line == refused.Line
		}
		if !found {
			t.Errorf("%s: OpenVox refuses line %d, the reader refused %v", name, refused.Line, f.Refused)
		}
	}
}
