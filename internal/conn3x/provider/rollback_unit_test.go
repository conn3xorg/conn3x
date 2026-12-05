// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"
)

func rollbackState(t *testing.T, typeName string, cfg cty.Value) []byte {
	t.Helper()
	state, err := unitCreate(t, typeName, cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ctyjson.Marshal(state, state.Type())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A line step's copy goes back with its mode, the file as it was is kept
// beside it, and a file changed since the apply is refused unless force.
func TestRollbackLineStep(t *testing.T) {
	ssh, dir := brShellHost(t)
	path := filepath.Join(dir, "app.conf")
	if err := os.WriteFile(path, []byte("a=1\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	cfg := eosStep("conn3x_line", map[string]cty.Value{"path": cty.StringVal(path), "line": cty.StringVal("b=2"), "backup": cty.True}, ssh)
	raw := rollbackState(t, "conn3x_line", cfg)

	if err := os.WriteFile(path, []byte("a=1\nb=2\nhand=edit\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Rollback(ctx, "conn3x_line", 0, raw, false); !errors.Is(err, ErrChangedSinceApply) {
		t.Fatalf("a file changed since the apply: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "a=1\nb=2\nhand=edit\n" {
		t.Fatalf("a refused rollback changed the file: %q", b)
	}

	got, err := Rollback(ctx, "conn3x_line", 0, raw, true)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "a=1\n" {
		t.Errorf("after rollback the file is %q", b)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("the file's mode after rollback: %v, %v", fi, err)
	}
	if b, _ := os.ReadFile(got.Saved); string(b) != "a=1\nb=2\nhand=edit\n" {
		t.Errorf("the copy of the file as it was holds %q", b)
	}

	// Applied again and left alone, it goes back without force.
	raw = rollbackState(t, "conn3x_line", cfg)
	if _, err := Rollback(ctx, "conn3x_line", 0, raw, false); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "a=1\n" {
		t.Errorf("after the second rollback the file is %q", b)
	}
}

// A file step, and so a template, with the file as the apply left it, goes
// back without force.
func TestRollbackFileStep(t *testing.T) {
	ssh, dir := brShellHost(t)
	path := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := eosStep("conn3x_file", map[string]cty.Value{"path": cty.StringVal(path), "content": cty.StringVal("new\n"), "mode": cty.StringVal("0644"), "backup": cty.True}, ssh)
	raw := rollbackState(t, "conn3x_file", cfg)
	got, err := Rollback(ctx, "conn3x_file", 0, raw, false)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "old\n" {
		t.Errorf("after rollback the file is %q", b)
	}
	// The copy kept the old file's mode, and so does the file put back.
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the file's mode after rollback: %v, %v", fi, err)
	}
	if !strings.HasSuffix(got.Backup, "~") || got.Path != path {
		t.Errorf("rolled back %+v", got)
	}
}

// A step without a backup, or of a type with none, is refused.
func TestRollbackRefuses(t *testing.T) {
	ssh, dir := brShellHost(t)
	path := filepath.Join(dir, "app.conf")
	if err := os.WriteFile(path, []byte("a=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	raw := rollbackState(t, "conn3x_line", eosStep("conn3x_line", map[string]cty.Value{"path": cty.StringVal(path), "line": cty.StringVal("b=2")}, ssh))
	if _, err := Rollback(ctx, "conn3x_line", 0, raw, true); err == nil || !strings.Contains(err.Error(), "no backup_file") {
		t.Errorf("no backup_file: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "a=1\nb=2\n" {
		t.Errorf("a refused rollback changed the file: %q", b)
	}
	if _, err := Rollback(ctx, "conn3x_package", 0, []byte(`{}`), true); err == nil || !strings.Contains(err.Error(), "conn3x_package") {
		t.Errorf("a package step: %v", err)
	}
}
