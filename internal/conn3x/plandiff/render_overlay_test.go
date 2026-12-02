// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package plandiff_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitchellh/colorstring"
	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"

	"github.com/opentofu/opentofu/internal/command/jsonformat/computed"
	"github.com/opentofu/opentofu/internal/command/jsonformat/differ"
	"github.com/opentofu/opentofu/internal/command/jsonformat/structured"
	"github.com/opentofu/opentofu/internal/command/jsonformat/structured/attribute_path"
	"github.com/opentofu/opentofu/internal/command/jsonprovider"
	"github.com/opentofu/opentofu/internal/conn3x/brand"
)

const overlayEnv = "CONN3X_PLANDIFF_OVERLAY"

// TestPatchedPlanWriteOnlyLines renders a pam_rule-like update through the
// branded plan differ. An in-place update must omit an unset write-only
// argument; a replacement forced by another argument must still show it.
func TestPatchedPlanWriteOnlyLines(t *testing.T) {
	if os.Getenv(overlayEnv) != "1" {
		runWithBrandOverlay(t)
		return
	}

	t.Run("in-place update hides unset validate", func(t *testing.T) {
		got := renderUpdate(t, attribute_path.Empty(false))
		if strings.Contains(got, "validate") {
			t.Fatalf("in-place update still printed validate:\n%s", got)
		}
		if !strings.Contains(got, "arguments") {
			t.Fatalf("plan lost the arguments change:\n%s", got)
		}
	})

	t.Run("replace forced by another argument still shows validate", func(t *testing.T) {
		got := renderUpdate(t, &attribute_path.PathMatcher{Paths: [][]any{{"arguments"}}})
		if !strings.Contains(got, "validate") || !strings.Contains(got, "(write-only attribute)") {
			t.Fatalf("replacement plan omitted validate:\n%s", got)
		}
	})
}

func renderUpdate(t *testing.T, replace attribute_path.Matcher) string {
	t.Helper()
	listType, err := ctyjson.MarshalType(cty.List(cty.String))
	if err != nil {
		t.Fatal(err)
	}
	stringType, err := ctyjson.MarshalType(cty.String)
	if err != nil {
		t.Fatal(err)
	}
	change := structured.Change{
		Before: map[string]any{
			"arguments": []any{"preauth"},
		},
		After: map[string]any{
			"arguments": []any{"preauth", "silent"},
		},
		ReplacePaths:       replace,
		RelevantAttributes: attribute_path.AlwaysMatcher(),
	}
	block := &jsonprovider.Block{
		Attributes: map[string]*jsonprovider.Attribute{
			"arguments": {AttributeType: json.RawMessage(listType)},
			"validate":  {AttributeType: json.RawMessage(stringType), WriteOnly: true, Optional: true},
		},
	}
	colorize := &colorstring.Colorize{Colors: colorstring.DefaultColors, Disable: true, Reset: true}
	return differ.ComputeDiffForBlock(change, block).RenderHuman(0, computed.NewRenderHumanOpts(colorize, false))
}

func runWithBrandOverlay(t *testing.T) {
	t.Helper()
	root := moduleRoot(t)
	overlay, err := brand.Generate(root, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "test", "-overlay", overlay, "-count=1", "-timeout", "60s", "-run", "^TestPatchedPlanWriteOnlyLines$", ".")
	cmd.Dir = filepath.Join(root, "internal", "conn3x", "plandiff")
	cmd.Env = append(os.Environ(), overlayEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("overlay test failed: %v\n%s", err, out)
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
