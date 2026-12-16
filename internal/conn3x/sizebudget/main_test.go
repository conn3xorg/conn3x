// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"debug/elf"
	"fmt"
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
	// conv returns one of 200 unique 52-byte strings, which the compiler
	// puts in an unnamed switch table, and nothing else uses them.
	dir := t.TempDir()
	var conv strings.Builder
	conv.WriteString("package conv\n\nfunc S(i int) string {\n\tswitch i {\n")
	for i := range 200 {
		fmt.Fprintf(&conv, "\tcase %d:\n\t\treturn %q\n", i, fmt.Sprintf("only the conv package uses this string, number %05d", i))
	}
	conv.WriteString("\t}\n\treturn \"\"\n}\n")
	for name, src := range map[string]string{
		"go.mod":       "module example.com/m\n\ngo 1.24\n",
		"main.go":      "package main\n\nimport (\n\t\"os\"\n\n\t\"example.com/m/conv\"\n)\n\nfunc main() { println(\"hello\", conv.S(len(os.Args))) }\n",
		"conv/conv.go": conv.String(),
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(t.TempDir(), "hello")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=-mod=mod", "GOWORK=off")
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

	f, err := elf.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	syms, err := f.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	isConv := func(name string) bool { return strings.HasPrefix(name, "example.com/m/conv.") }
	ownAll := func(string) bool { return true }
	pcln := f.Section(".gopclntab")
	if n, err := funcTables(pcln, syms, ownAll, 1, 1); err != nil || pcln.Size-n > 256 {
		t.Errorf("all functions own %d of %d bytes of .gopclntab (%v); want all but the header", n, pcln.Size, err)
	}
	if n, err := funcTables(pcln, syms, isConv, 0, 1); err != nil || n == 0 || n > 4096 {
		t.Errorf("conv.S owns %d bytes of .gopclntab (%v)", n, err)
	}
	// The strings and their 16-byte headers in the table, give or take
	// alignment.
	if n, err := rodata(f, syms, isConv); err != nil || n < 200*(52+16) || n > 200*(52+16)+512 {
		t.Errorf("conv owns %d unnamed .rodata bytes (%v), want about %d", n, err, 200*(52+16))
	}
}
