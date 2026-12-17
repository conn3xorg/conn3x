// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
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
	// main also holds an integer in .noptrdata and conv one in .data, and
	// an agent package embeds a 4,096-byte agent the way conn3x does.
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
	conv.WriteString("\t}\n\treturn \"\"\n}\n\n" + vars("conv") +
		"\nvar b byte\n\nvar Ptr = struct {\n\tP *byte\n\tN uintptr\n}{&b, 1}\n")
	agent := make([]byte, 4096)
	for i := range agent {
		agent[i] = byte(i*7 + i/251)
	}
	for name, src := range map[string]string{
		"go.mod": "module github.com/opentofu/opentofu\n\ngo 1.24\n",
		"main.go": "package main\n\nimport (\n\t\"os\"\n\n\t\"github.com/opentofu/opentofu/conv\"\n\t\"github.com/opentofu/opentofu/internal/conn3x/agent\"\n)\n\n" + vars("main") +
			"\nvar Limit uint64 = 1\n\nfunc main() {\n\tn := len(os.Args)\n\tprintln(conv.S(n), conv.Slice[n], conv.Nested[n][n], conv.Structs[n].Aliases[n], Slice[n], Nested[n][n], Structs[n].Aliases[n], conv.Ptr.N, Limit, agent.Size())\n}\n",
		"conv/conv.go":                   conv.String(),
		"internal/conn3x/agent/agent.go": "package agent\n\nimport \"embed\"\n\n//go:embed payload\nvar embedded embed.FS\n\nfunc Size() int {\n\tb, _ := embedded.ReadFile(\"payload/conn3x-agent-linux-amd64.gz\")\n\treturn len(b)\n}\n",
		"internal/conn3x/agent/payload/conn3x-agent-linux-amd64.gz": string(agent),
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
	all, every, err := measure(bin, 4096, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if all != total-4096 {
		t.Errorf("skipping the agent gave %d, want %d", all, total-4096)
	}
	if _, _, err := measure(bin, 100, func(string) bool { return true }); err == nil {
		t.Error("skipping 100 bytes of a 4,096-byte agent did not fail")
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
	isConv := func(name string) bool { return strings.HasPrefix(name, "github.com/opentofu/opentofu/conv.") }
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
	for who, want := range map[string]int{"github.com/opentofu/opentofu/conv.": 800 * (52 + 16), "main.": 600 * (52 + 16)} {
		n, err := unnamed(f, syms, func(name string) bool { return strings.HasPrefix(name, who) }, nil)
		if err != nil || n < uint64(want)-1024 || n > uint64(want)+3072 {
			t.Errorf("%s owns %d unnamed bytes (%v), want about %d", who, n, err, want)
		}
	}

	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	// Integers that look like pointers must not move bytes: main's Limit
	// in .noptrdata set to an address inside one of conv's strings, and
	// conv's Ptr.N in .data set to one inside the agent.
	agents, err := skipped(f, syms, 4096)
	if err != nil || len(agents) != 1 {
		t.Fatalf("found the agent at %v (%v)", agents, err)
	}
	// A file list pointer near 2^64 must fail, not wrap and panic (#2131).
	{
		s, ok := symbol(syms, agentFiles)
		if !ok {
			t.Fatalf("no %s", agentFiles)
		}
		sec := f.Sections[s.Section]
		c := slices.Clone(b)
		off := sec.Offset + s.Value - sec.Addr
		ptr := le.Uint64(c[off:])
		// A pointer near 2^64, and a count whose size wraps to 16 bytes, (2^65+16)/48.
		for i, h := range [][2]uint64{{^uint64(0) - 15, 1}, {ptr, (1<<65 + 16) / 48}} {
			le.PutUint64(c[off:], h[0])
			le.PutUint64(c[off+8:], h[1])
			bad := filepath.Join(t.TempDir(), fmt.Sprint("wrap", i))
			if err := os.WriteFile(bad, c, 0o600); err != nil {
				t.Fatal(err)
			}
			g, err := elf.Open(bad)
			if err != nil {
				t.Fatal(err)
			}
			at, err := skipped(g, syms, 4096)
			g.Close()
			if err == nil {
				t.Errorf("file list %#x gave %v, want an error", h, at)
			}
		}
	}
	rodata := f.Section(".rodata")
	rd, err := rodata.Data()
	if err != nil {
		t.Fatal(err)
	}
	str := bytes.Index(rd, []byte("only conv uses this string, it is number 01000 here"))
	if str < 0 {
		t.Fatal("no conv string in .rodata")
	}
	// And conv's Ptr.N set to main's unnamed outer array of Nested in
	// .data, which only the GC bitmap tells from a pointer (#2131).
	nested, ok := symbol(syms, "main.Nested")
	if !ok {
		t.Fatal("no main.Nested")
	}
	data := f.Section(".data")
	outer := le.Uint64(b[data.Offset+nested.Value-data.Addr:])
	if outer < data.Addr || outer >= data.Addr+data.Size {
		t.Fatalf("main.Nested's array is at %#x, not in .data", outer)
	}
	isMain := func(name string) bool { return strings.HasPrefix(name, "main.") }
	for _, c := range []struct {
		name string
		to   uint64
	}{
		{"main.Limit", rodata.Addr + uint64(str) + 8},
		{"github.com/opentofu/opentofu/conv.Ptr", agents[0][0] + 100},
		{"github.com/opentofu/opentofu/conv.Ptr", outer},
	} {
		s, ok := symbol(syms, c.name)
		if !ok {
			t.Fatalf("no %s", c.name)
		}
		sec := f.Sections[s.Section]
		off := sec.Offset + s.Value - sec.Addr
		if c.name != "main.Limit" {
			off += 8 // Ptr.N
		}
		mod := slices.Clone(b)
		le.PutUint64(mod[off:], c.to)
		bad := filepath.Join(t.TempDir(), "bad")
		if err := os.WriteFile(bad, mod, 0o600); err != nil {
			t.Fatal(err)
		}
		for who, own := range map[string]func(string) bool{"conv": isConv, "main": isMain} {
			_, want, err := measure(bin, 4096, own)
			if err != nil {
				t.Fatal(err)
			}
			if _, got, err := measure(bad, 4096, own); err != nil || got != want {
				t.Errorf("%s = %#x: %s owns %d bytes (%v), want %d", c.name, c.to, who, got, err, want)
			}
		}
	}

	// A binary without the GC bitmap must fail, not read every word.
	{
		gc, ok := symbol(syms, "runtime.gcdata")
		if !ok {
			t.Fatal("no runtime.gcdata")
		}
		renamed := slices.DeleteFunc(slices.Clone(syms), func(s elf.Symbol) bool { return s == gc })
		if n, err := unnamed(f, renamed, isConv, nil); err == nil {
			t.Errorf("without runtime.gcdata: measured %d bytes, want an error", n)
		}
	}

	// A wrong function count or table offset, or one wrong function name,
	// must fail, not under-count.
	h := b[pcln.Offset:]
	fn := le.Uint64(h[64:]) + uint64(le.Uint32(h[le.Uint64(h[64:])+4:]))
	convS := bytes.Index(h[le.Uint64(h[32:]):le.Uint64(h[40:])], []byte("github.com/opentofu/opentofu/conv.S\x00"))
	if convS < 0 {
		t.Fatal("no conv.S in the function name table")
	}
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
		"conv.S renamed":    func(h []byte) { h[le.Uint64(h[32:])+uint64(convS)+34] = 'T' },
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
