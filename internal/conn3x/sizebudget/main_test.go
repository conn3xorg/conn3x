// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestMeasure(t *testing.T) {
	if testing.Short() {
		t.Skip("links a binary")
	}
	// conv returns one of 200 unique 52-byte strings, which the compiler
	// puts in an unnamed switch table. conv and main each hold 600 more of
	// their own: 200 in a []string, 200 in a [][]string and 200 in a
	// []struct{...; []string}, whose backing arrays are all unnamed and
	// the inner ones two pointers from a name. Nothing else uses them.
	dir := t.TempDir()
	lit := func(who string, i int) string {
		return fmt.Sprintf("%q", fmt.Sprintf("only %-4s uses this string, it is number %05d here", who, i))
	}
	vars := func(who string) string {
		var b strings.Builder
		b.WriteString("var Slice = []string{\n")
		for i := range 200 {
			fmt.Fprintf(&b, "\t%s,\n", lit(who, i))
		}
		b.WriteString("}\n\nvar Nested = [][]string{\n")
		for i := range 20 {
			b.WriteString("\t{")
			for j := range 10 {
				fmt.Fprintf(&b, "%s, ", lit(who, 1000+i*10+j))
			}
			b.WriteString("},\n")
		}
		b.WriteString("}\n\nvar Structs = []struct {\n\tName    string\n\tAliases []string\n}{\n")
		for i := range 20 {
			fmt.Fprintf(&b, "\t{%s, []string{", lit(who, 2000+i*10))
			for j := 1; j < 10; j++ {
				fmt.Fprintf(&b, "%s, ", lit(who, 2000+i*10+j))
			}
			b.WriteString("}},\n")
		}
		b.WriteString("}\n")
		return b.String()
	}
	var conv strings.Builder
	conv.WriteString("package conv\n\nfunc S(i int) string {\n\tswitch i {\n")
	for i := range 200 {
		fmt.Fprintf(&conv, "\tcase %d:\n\t\treturn %q\n", i, fmt.Sprintf("only the conv package uses this string, number %05d", i))
	}
	conv.WriteString("\t}\n\treturn \"\"\n}\n\n" + vars("conv"))
	for name, src := range map[string]string{
		"go.mod": "module example.com/m\n\ngo 1.24\n",
		"main.go": "package main\n\nimport (\n\t\"os\"\n\n\t\"example.com/m/conv\"\n)\n\n" + vars("main") +
			"\nfunc main() {\n\tn := len(os.Args)\n\tprintln(conv.S(n), conv.Slice[n], conv.Nested[n][n], conv.Structs[n].Aliases[n], Slice[n], Nested[n][n], Structs[n].Aliases[n])\n}\n",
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
	// Each side's strings and their 16-byte headers, give or take
	// alignment and the outer arrays (40 × 24 and 20 × 40 bytes), and
	// none of the other's: 200 strings would be 13,600 bytes.
	for who, want := range map[string]int{"example.com/m/conv.": 800 * (52 + 16), "main.": 600 * (52 + 16)} {
		n, err := unnamed(f, syms, func(name string) bool { return strings.HasPrefix(name, who) })
		if err != nil || n < uint64(want)-1024 || n > uint64(want)+3072 {
			t.Errorf("%s owns %d unnamed bytes (%v), want about %d", who, n, err, want)
		}
	}

	// A wrong function count or table offset must fail, not under-count.
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	h := b[pcln.Offset:]
	le := binary.LittleEndian
	fn := le.Uint64(h[64:]) + uint64(le.Uint32(h[le.Uint64(h[64:])+4:]))
	for what, corrupt := range map[string]func(h []byte){
		"no functions":      func(h []byte) { le.PutUint64(h[8:], 0) },
		"half the count":    func(h []byte) { le.PutUint64(h[8:], le.Uint64(h[8:])/2) },
		"huge count":        func(h []byte) { le.PutUint64(h[8:], 1<<62) },
		"zero name offset":  func(h []byte) { le.PutUint64(h[32:], 0) },
		"zero pctab offset": func(h []byte) { le.PutUint64(h[56:], 0) },
		"name table +4":     func(h []byte) { le.PutUint64(h[32:], le.Uint64(h[32:])+4) },
		"CU table -4":       func(h []byte) { le.PutUint64(h[40:], le.Uint64(h[40:])-4) },
		"file table +4":     func(h []byte) { le.PutUint64(h[48:], le.Uint64(h[48:])+4) },
		"pctab +4":          func(h []byte) { le.PutUint64(h[56:], le.Uint64(h[56:])+4) },
		"name out of range": func(h []byte) { le.PutUint32(h[fn+4:], 1<<31-1) },
	} {
		c := slices.Clone(b)
		corrupt(c[pcln.Offset:])
		bad := filepath.Join(t.TempDir(), "bad")
		if err := os.WriteFile(bad, c, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, n, err := measure(bad, 0, ownAll); err == nil {
			t.Errorf("%s: measured %d bytes, want an error", what, n)
		}
	}
}
