// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Command sizebudget prints how many bytes of a linux/amd64 ELF conn3x the
// converters own, and how many more the rest of it loads than tofu does.
// scripts/size-budget.sh builds both binaries and checks the numbers.
//
//	go run ./internal/conn3x/sizebudget -skip AGENT_BYTES conn3x tofu
//
// Sizes are sums of loaded sections, not file sizes, so page rounding never
// moves them. A byte is the converters' when it would go away without them:
//
//   - Bytes the symbol table names go to their package.
//   - Go's function tables (.gopclntab) are split per function: each
//     function's functab entry and _func record, and the name, line, file
//     and PC-value tables and funcdata it points to. A table several
//     functions share is the converters' only when all of them are. The
//     runtime's PC lookup table, one fixed-size bucket per 4 KB of code,
//     is split by code share.
//   - Unnamed bytes in .rodata, .noptrdata and .data, mostly string data
//     and the switch tables and static arrays that point at it, are split
//     by reference: a RIP-relative LEAQ in a function or a pointer in
//     named data, followed one more hop from any unnamed bytes into the
//     strings. An item is the converters' when only converter code and
//     data point at it; unnamed bytes nothing points at are the rest's.
//
// Other unnamed bytes, such as padding and constants loaded without a LEAQ,
// stay with whatever item precedes them. Type descriptors in .go.type,
// which the symbol table does not name, stay with the rest.
package main

import (
	"cmp"
	"debug/elf"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"slices"
)

var converter = regexp.MustCompile(`^(type:)?github\.com/opentofu/opentofu/internal/conn3x/convert[./]`).MatchString

func main() {
	skip := flag.Uint64("skip", 0, "bytes to leave out of conn3x: the embedded agents")
	flag.Parse()
	if flag.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: sizebudget -skip N conn3x tofu")
		os.Exit(2)
	}
	total, conv, err := measure(flag.Arg(0), *skip, converter)
	if err == nil {
		var tofu uint64
		tofu, _, err = measure(flag.Arg(1), 0, func(string) bool { return false })
		if err == nil {
			fmt.Println(conv, int64(total-conv)-int64(tofu))
			return
		}
	}
	fmt.Fprintln(os.Stderr, "sizebudget:", err)
	os.Exit(1)
}

// refs counts, per address, how many things point at it and how many of
// those the converters own.
type refs map[uint64][2]int

func (r refs) add(addr uint64, mine bool) {
	c := r[addr]
	c[0]++
	if mine {
		c[1]++
	}
	r[addr] = c
}

// owned sums the bytes in [lo, hi) from each address pointed at up to the
// next one, for the addresses only owned things point at. Tables are laid
// out back to back, so the gap to the next one is a table's size plus its
// padding.
func (r refs) owned(lo, hi uint64) (n uint64) {
	var at []uint64
	for a := range r {
		if a >= lo && a < hi {
			at = append(at, a)
		}
	}
	slices.Sort(at)
	for i, a := range at {
		end := hi
		if i+1 < len(at) {
			end = at[i+1]
		}
		if c := r[a]; c[0] == c[1] {
			n += end - a
		}
	}
	return n
}

// from returns the bytes in [lo, hi) from the first address pointed at.
func (r refs) from(lo, hi uint64) uint64 {
	first := hi
	for a := range r {
		if a >= lo && a < first {
			first = a
		}
	}
	return hi - first
}

// measure returns the bytes the ELF binary at path loads, less skip, and how
// many of them would go with the code own matches.
func measure(path string, skip uint64, own func(string) bool) (total, owned uint64, err error) {
	f, err := elf.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	if f.Machine != elf.EM_X86_64 {
		return 0, 0, fmt.Errorf("%s: built for %v, want linux/amd64", path, f.Machine)
	}
	syms, err := f.Symbols()
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w (built with -s?)", path, err)
	}
	for _, s := range f.Sections {
		if loaded(s) {
			total += s.Size
		}
	}
	if total < skip {
		return 0, 0, fmt.Errorf("%s loads %d bytes, fewer than the %d to skip", path, total, skip)
	}
	total -= skip

	var named, text, ownText uint64
	for _, s := range syms {
		if int(s.Section) >= len(f.Sections) || !loaded(f.Sections[s.Section]) {
			continue
		}
		sec := f.Sections[s.Section]
		// .gopclntab is split per function below; its go:func.* symbol
		// is not any one package's.
		if sec.Name == ".gopclntab" {
			continue
		}
		named += s.Size
		mine := own(s.Name)
		if mine {
			owned += s.Size
		}
		if sec.Name == ".text" {
			text += s.Size
			if mine {
				ownText += s.Size
			}
		}
	}
	pcln := f.Section(".gopclntab")
	if pcln == nil || text == 0 || named+pcln.Size > total {
		return 0, 0, fmt.Errorf("%s: symbols name %d of %d loaded bytes, %d of them code; not a Go binary?", path, named, total, text)
	}
	n, err := funcTables(pcln, syms, own, ownText, text)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", path, err)
	}
	owned += n
	n, err = unnamed(f, syms, own)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", path, err)
	}
	return total, owned + n, nil
}

func loaded(s *elf.Section) bool { return s.Flags&elf.SHF_ALLOC != 0 && s.Type != elf.SHT_NOBITS }

func symbol(syms []elf.Symbol, name string) (elf.Symbol, bool) {
	for _, s := range syms {
		if s.Name == name {
			return s, true
		}
	}
	return elf.Symbol{}, false
}

// funcTables returns the bytes of .gopclntab the functions own matches would
// take with them. The layout is the Go 1.20+ one runtime/symtab.go reads.
func funcTables(sec *elf.Section, syms []elf.Symbol, own func(string) bool, ownText, text uint64) (uint64, error) {
	d, err := sec.Data()
	if err != nil {
		return 0, err
	}
	le := binary.LittleEndian
	if len(d) < 72 || le.Uint32(d) != 0xfffffff1 || d[7] != 8 {
		return 0, errors.New(".gopclntab is not the Go 1.20+ 64-bit layout")
	}
	gofunc, ok1 := symbol(syms, "go:func.*")
	ftab, ok2 := symbol(syms, "runtime.findfunctab")
	if !ok1 || !ok2 {
		return 0, errors.New("no go:func.* or runtime.findfunctab symbol")
	}
	base := sec.Addr
	nfunc := le.Uint64(d[8:])
	names, cus, files, pcs, funcs := le.Uint64(d[32:]), le.Uint64(d[40:]), le.Uint64(d[48:]), le.Uint64(d[56:]), le.Uint64(d[64:])
	gf := gofunc.Value - base
	// The header is 72 bytes; the tables follow it in this order.
	if nfunc == 0 || nfunc >= uint64(len(d))/8 || names < 72 || names >= cus || cus >= files || files >= pcs || pcs >= funcs || funcs+(nfunc+1)*8 > gf || gf+gofunc.Size > uint64(len(d)) {
		return 0, errors.New(".gopclntab header is out of order")
	}
	u32 := func(off uint64) (uint32, error) {
		if off+4 > uint64(len(d)) {
			return 0, errors.New(".gopclntab offset out of range")
		}
		return le.Uint32(d[off:]), nil
	}

	r := refs{}
	var owned uint64
	type inl struct {
		at   uint64
		mine bool
	}
	var trees []inl
	first := ^uint32(0)
	for i := range nfunc {
		off, err := u32(funcs + i*8 + 4)
		if err != nil {
			return 0, err
		}
		first = min(first, off)
		fn := funcs + uint64(off)
		var w [11]uint32 // entryOff ... startLine, then funcID, flag, pad, nfuncdata
		for j := range w {
			if w[j], err = u32(fn + uint64(j)*4); err != nil {
				return 0, err
			}
		}
		name := names + uint64(w[1])
		if name >= cus {
			return 0, fmt.Errorf("function %d's name is past the name table", i)
		}
		end := name
		for end < cus && d[end] != 0 {
			end++
		}
		mine := own(string(d[name:end]))
		if mine {
			owned += 8 // its functab entry
		}
		r.add(base+fn, mine)
		r.add(base+name, mine)
		r.add(base+cus+uint64(w[8])*4, mine)
		npc, nfd := uint64(w[7]), uint64(w[10]>>24)
		for _, pc := range w[4:7] {
			if pc != 0 {
				r.add(base+pcs+uint64(pc), mine)
			}
		}
		for j := range npc + nfd {
			v, err := u32(fn + 44 + j*4)
			if err != nil {
				return 0, err
			}
			switch {
			case j < npc && v != 0:
				r.add(base+pcs+uint64(v), mine)
			case j >= npc && v != ^uint32(0):
				r.add(gofunc.Value+uint64(v), mine)
				if j-npc == 3 { // FUNCDATA_InlTree
					trees = append(trees, inl{gofunc.Value + uint64(v), mine})
				}
			}
		}
	}

	// Each CU's slice of cutab points into filetab; a file name is the
	// converters' when only their CUs list it.
	var cuAt []uint64
	for a := range r {
		if a >= base+cus && a < base+files {
			cuAt = append(cuAt, a)
		}
	}
	slices.Sort(cuAt)
	for i, a := range cuAt {
		end := base + files
		if i+1 < len(cuAt) {
			end = cuAt[i+1]
		}
		c := r[a]
		for e := a; e+4 <= end; e += 4 {
			if v, _ := u32(e - base); v != ^uint32(0) {
				r.add(base+files+uint64(v), c[0] == c[1])
			}
		}
	}

	// Inlined calls name the functions inlined into their caller; parse
	// each inline tree up to the next funcdata.
	var fdAt []uint64
	for a := range r {
		if a >= gofunc.Value && a < gofunc.Value+gofunc.Size {
			fdAt = append(fdAt, a)
		}
	}
	slices.Sort(fdAt)
	for _, t := range trees {
		i, _ := slices.BinarySearch(fdAt, t.at)
		end := gofunc.Value + gofunc.Size
		if i+1 < len(fdAt) {
			end = fdAt[i+1]
		}
		for e := t.at - base; e+16 <= end-base; e += 16 {
			v, _ := u32(e + 4)
			if n := names + uint64(v); n < cus {
				r.add(base+n, t.mine)
			}
		}
	}

	// The _func records start right after functab's nfunc+1 entries, and
	// every table but the header must belong to some function; a wrong
	// count or offset would otherwise under-count without a word.
	if uint64(first) != (nfunc+1)*8 {
		return 0, fmt.Errorf(".gopclntab lists %d functions, but its records start at %d", nfunc, first)
	}
	covered := 72 + (nfunc+1)*8 + ftab.Size + r.from(base+names, base+cus) + r.from(base+cus, base+files) +
		r.from(base+files, base+pcs) + r.from(base+pcs, base+funcs) +
		r.from(base+funcs, gofunc.Value) + r.from(gofunc.Value, gofunc.Value+gofunc.Size)
	if covered > uint64(len(d)) || uint64(len(d))-covered > 256 {
		return 0, fmt.Errorf("functions account for %d of the %d bytes of .gopclntab", covered, len(d))
	}

	owned += r.owned(base+names, base+cus) + r.owned(base+cus, base+files) +
		r.owned(base+files, base+pcs) + r.owned(base+pcs, base+funcs) +
		r.owned(base+funcs, gofunc.Value) + r.owned(gofunc.Value, gofunc.Value+gofunc.Size)
	return owned + ftab.Size*ownText/text, nil
}

// unnamed returns the bytes no symbol names in .rodata, .noptrdata and
// .data that only code and data own matches point at: mostly string data, and
// the switch tables and static arrays that point at it. A RIP-relative
// LEAQ in a function or a pointer in named data points at an item, which
// runs to the next address pointed at. Pointers in unnamed bytes are then
// followed one hop into the string data, which holds no pointers; bytes
// before the first item in a run, and unnamed bytes in other sections,
// are the rest's.
func unnamed(f *elf.File, syms []elf.Symbol, own func(string) bool) (uint64, error) {
	type span struct {
		lo, hi uint64
		b      []byte
		// Only these sections' unnamed bytes are split. Elsewhere, in
		// .go.type above all, they stay with the rest, and so do the
		// strings they point at.
		split bool
	}
	var gaps []span
	var strs span
	var strAt uint64
	type sym struct {
		elf.Symbol
		b []byte
	}
	var named []sym
	for _, sec := range f.Sections {
		if !loaded(sec) || sec.Name == ".text" || sec.Name == ".gopclntab" {
			continue
		}
		d, err := sec.Data()
		if err != nil {
			return 0, err
		}
		split := sec.Name == ".rodata" || sec.Name == ".noptrdata" || sec.Name == ".data"
		var in []elf.Symbol
		for _, s := range syms {
			if s.Value >= sec.Addr && s.Value < sec.Addr+sec.Size {
				in = append(in, s)
				if s.Name == "go:string.*" {
					strAt = s.Value
				}
			}
		}
		slices.SortFunc(in, func(a, b elf.Symbol) int { return cmp.Compare(a.Value, b.Value) })
		at := sec.Addr
		for _, s := range append(in, elf.Symbol{Value: sec.Addr + sec.Size}) {
			if s.Value > at {
				gaps = append(gaps, span{at, s.Value, d[at-sec.Addr : s.Value-sec.Addr], split})
			}
			at = max(at, s.Value+s.Size)
			if s.Size > 0 && s.Value+s.Size <= sec.Addr+sec.Size {
				named = append(named, sym{s, d[s.Value-sec.Addr : s.Value-sec.Addr+s.Size]})
			}
		}
	}
	slices.SortFunc(gaps, func(a, b span) int { return cmp.Compare(a.lo, b.lo) })
	// The string data is the unnamed run go:string.* marks.
	for _, g := range gaps {
		if g.lo == strAt {
			strs = g
		}
	}
	if strs.hi == 0 {
		return 0, errors.New("no string data after go:string.*")
	}
	gap := func(t uint64) bool {
		_, found := slices.BinarySearchFunc(gaps, t, func(g span, t uint64) int {
			if g.hi <= t {
				return -1
			}
			if g.lo > t {
				return 1
			}
			return 0
		})
		return found
	}

	r := refs{}
	text := f.Section(".text")
	td, err := text.Data()
	if err != nil {
		return 0, err
	}
	for _, s := range syms {
		if s.Size == 0 || s.Value < text.Addr || s.Value+s.Size > text.Addr+text.Size {
			continue
		}
		b := td[s.Value-text.Addr : s.Value-text.Addr+s.Size]
		mine := own(s.Name)
		// LEAQ sym(RIP), reg: REX.W, 0x8D, ModRM mod=00 rm=101, disp32
		// from the next instruction. Bytes that only look like one would
		// also have to land in an unnamed item.
		for i := 0; i+7 <= len(b); i++ {
			if b[i]&0xf8 == 0x48 && b[i+1] == 0x8d && b[i+2]&0xc7 == 0x05 {
				t := s.Value + uint64(i) + 7 + uint64(int64(int32(binary.LittleEndian.Uint32(b[i+3:]))))
				if gap(t) {
					r.add(t, mine)
				}
			}
		}
	}
	for _, s := range named {
		mine := own(s.Name)
		for a := (s.Value + 7) &^ 7; a+8 <= s.Value+s.Size; a += 8 {
			if t := binary.LittleEndian.Uint64(s.b[a-s.Value:]); gap(t) {
				r.add(t, mine)
			}
		}
	}

	var owned uint64
	hop := refs{}
	keys := make([]uint64, 0, len(r))
	for a := range r {
		keys = append(keys, a)
	}
	slices.Sort(keys)
	for _, g := range gaps {
		if g.lo == strs.lo {
			continue
		}
		i, _ := slices.BinarySearch(keys, g.lo+1)
		j, _ := slices.BinarySearch(keys, g.hi)
		items := append([]uint64{g.lo}, keys[i:j]...)
		for i, a := range items {
			end := g.hi
			if i+1 < len(items) {
				end = items[i+1]
			}
			c, ok := r[a]
			mine := g.split && ok && c[0] == c[1]
			if mine {
				owned += end - a
			}
			for p := (a + 7) &^ 7; p+8 <= end; p += 8 {
				if t := binary.LittleEndian.Uint64(g.b[p-g.lo:]); t >= strs.lo && t < strs.hi {
					hop.add(t, mine)
				}
			}
		}
	}
	for a, c := range hop {
		r[a] = [2]int{r[a][0] + c[0], r[a][1] + c[1]}
	}
	return owned + r.owned(strs.lo, strs.hi), nil
}
