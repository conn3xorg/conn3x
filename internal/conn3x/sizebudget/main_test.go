// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMeasure(t *testing.T) {
	if testing.Short() {
		t.Skip("links a binary")
	}
	bin := filepath.Join(t.TempDir(), "hello")
	src := filepath.Join(t.TempDir(), "main.go")
	if err := os.WriteFile(src, []byte("package main\n\nfunc main() { println(\"hello\") }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", bin, src)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	total, none, err := measure(bin, 0, func(string) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	if none != 0 {
		t.Errorf("owning no symbols owned %d bytes", none)
	}
	all, every, err := measure(bin, 100, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if all != total-100 {
		t.Errorf("skipping 100 bytes gave %d, want %d", all, total-100)
	}
	_, rt, err := measure(bin, 0, func(name string) bool { return strings.HasPrefix(name, "runtime.") })
	if err != nil {
		t.Fatal(err)
	}
	// Owning every symbol owns all of .gopclntab; only unnamed bytes are left out.
	if rt == 0 || rt >= every || every > total {
		t.Errorf("runtime owns %d, everything %d, of %d", rt, every, total)
	}
}
