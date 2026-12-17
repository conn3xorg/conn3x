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
//     is split by code share. The walk must account for the whole section
//     but its header, and its names must match the symbol table's.
//   - Unnamed bytes in .rodata, .noptrdata and .data, mostly string data
//     and the switch tables and static arrays that point at it, are split
//     by reference. A RIP-relative LEAQ in a function, or a pointer in
//     named or unnamed data outside .noptrdata, starts an item that runs
//     to the next one. .noptrdata holds no pointers, only integers that
//     may look like them, and in .data only the words the runtime's GC
//     bitmap (runtime.gcdata) marks are pointers.
//     Ownership follows pointer chains of any length: an item is the
//     converters' when a chain from converter code or data reaches it and
//     nothing else points at it, directly or through other unnamed bytes.
//
// Unnamed bytes nothing points at, such as padding and constants loaded
// without a LEAQ, stay with the item before them. The embedded agents that
// -skip leaves out are the rest's, and nothing points into them, so the
// converters can never own their bytes. Type descriptors in
// .go.type, which the symbol table does not name, stay with the rest.
package main

import (
	"cmp"
	"debug/elf"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"strings"
)

var converter = regexp.MustCompile(`^(type:)?github\.com/opentofu/opentofu/internal/conn3x/convert[./]`).MatchString

// agentFiles is the file list of the embed.FS holding the agents, and
// agentPrefix the names of the files in it that -skip leaves out.
const (
	agentFiles  = "github.com/opentofu/opentofu/internal/conn3x/agent.embedded.files"
	agentPrefix = "payload/conn3x-agent-"
)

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
	agents, err := skipped(f, syms, skip)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", path, err)
	}
	n, err = unnamed(f, syms, own, agents)
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w", path, err)
	}
	return total, owned + n, nil
}

func loaded(s *elf.Section) bool { return s.Flags&elf.SHF_ALLOC != 0 && s.Type != elf.SHT_NOBITS }

// skipped returns where the skip bytes of embedded agents are: the data of
// the agentPrefix files in agentFiles, which must add up to skip.
func skipped(f *elf.File, syms []elf.Symbol, skip uint64) ([][2]uint64, error) {
	if skip == 0 {
		return nil, nil
	}
	read := func(a, n uint64) ([]byte, error) {
		for _, s := range f.Sections {
			// Written without a+n, which wraps on a corrupt file list.
			if loaded(s) && a >= s.Addr && n <= s.Size && a-s.Addr <= s.Size-n {
				d, err := s.Data()
				if err != nil {
					return nil, err
				}
				if o := a - s.Addr; o <= uint64(len(d)) && n <= uint64(len(d))-o {
					return d[o : o+n], nil
				}
			}
		}
		return nil, fmt.Errorf("%d bytes at %#x are not loaded", n, a)
	}
	list, ok := symbol(syms, agentFiles)
	if !ok {
		return nil, fmt.Errorf("no %s symbol to find the %d bytes to skip", agentFiles, skip)
	}
	le := binary.LittleEndian
	h, err := read(list.Value, 16)
	if err != nil {
		return nil, err
	}
	// []struct{ name, data string; hash [16]byte }, as embed.FS lays it out.
	count := le.Uint64(h[8:])
	if count > math.MaxUint64/48 {
		return nil, fmt.Errorf("the embed file list claims %d files", count)
	}
	files, err := read(le.Uint64(h), count*48)
	if err != nil {
		return nil, err
	}
	var at [][2]uint64
	var sum uint64
	for e := 0; e < len(files); e += 48 {
		name, err := read(le.Uint64(files[e:]), le.Uint64(files[e+8:]))
		if err != nil {
			return nil, err
		}
		if lo, n := le.Uint64(files[e+16:]), le.Uint64(files[e+24:]); strings.HasPrefix(string(name), agentPrefix) && n > 0 {
			at = append(at, [2]uint64{lo, lo + n})
			sum += n
		}
	}
	if sum != skip {
		return nil, fmt.Errorf("the embedded agents are %d bytes, not the %d to skip", sum, skip)
	}
	return at, nil
}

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
	textAt, ok3 := symbol(syms, "runtime.text")
	if !ok1 || !ok2 || !ok3 {
		return 0, errors.New("no go:func.*, runtime.findfunctab or runtime.text symbol")
	}
	// The names read from the table must be the symbol table's names for
	// the functions at those entries, so neither a shifted name table nor
	// one renamed function can pass. Only their spelling (·, .abi0) may
	// differ.
	norm := strings.NewReplacer("·", ".", ".abi0", "").Replace
	var wrong uint64
	atEntry := map[uint64]string{}
	for _, s := range syms {
		if elf.ST_TYPE(s.Info) == elf.STT_FUNC {
			atEntry[s.Value] = norm(s.Name)
		}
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
		fname := string(d[name:end])
		if atEntry[textAt.Value+uint64(w[0])] != norm(fname) {
			wrong++
		}
		mine := own(fname)
		// Every file the function's code is in must resolve through its
		// CU's list to a file name; the linker writes ^0 only for files no
		// live function uses. This catches a shifted CU table.
		if w[5] != 0 {
			err := pcvalues(d, pcs+uint64(w[5]), funcs, func(v int32) error {
				e, err := u32(cus + (uint64(w[8])+uint64(v))*4)
				if v < 0 || err != nil || cus+(uint64(w[8])+uint64(v))*4 >= files || e == ^uint32(0) ||
					files+uint64(e) >= pcs || (e > 0 && d[files+uint64(e)-1] != 0) {
					return fmt.Errorf("function %d's file %d does not resolve to a file name", i, v)
				}
				return nil
			})
			if err != nil {
				return 0, err
			}
		}
		if mine {
			owned += 8 // its functab entry
		}
		r.add(base+fn, mine)
		r.add(base+name, mine)
		r.add(base+cus+uint64(w[8])*4, mine)
		npc, nfd := uint64(w[7]), uint64(w[10]>>24)
		// PC-value tables end in a 0 byte, so one comes before each.
		pctab := func(v uint32) error {
			if pcs+uint64(v) >= funcs || d[pcs+uint64(v)-1] != 0 {
				return fmt.Errorf("function %d's PC-value table at %d does not follow one", i, v)
			}
			r.add(base+pcs+uint64(v), mine)
			return nil
		}
		for _, pc := range w[4:7] {
			if pc != 0 {
				if err := pctab(pc); err != nil {
					return 0, err
				}
			}
		}
		for j := range npc + nfd {
			v, err := u32(fn + 44 + j*4)
			if err != nil {
				return 0, err
			}
			switch {
			case j < npc && v != 0:
				if err := pctab(v); err != nil {
					return 0, err
				}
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
				// File names are NUL-terminated and back to back.
				if files+uint64(v) >= pcs || (v > 0 && d[files+uint64(v)-1] != 0) {
					return 0, fmt.Errorf("a file list points at %d, not at a file name", v)
				}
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

	if wrong > 0 {
		return 0, fmt.Errorf(".gopclntab and the symbol table disagree on %d of %d function names", wrong, nfunc)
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

// pcvalues calls f with each value of the PC-value table at off, which must
// end before limit: pairs of varint value and PC deltas, as runtime.step
// reads them, ending at a 0 value delta.
func pcvalues(d []byte, off, limit uint64, f func(int32) error) error {
	val := int32(-1)
	for first := true; ; first = false {
		if off >= limit {
			return errors.New("a PC-value table runs past its table")
		}
		u, n := binary.Uvarint(d[off:limit])
		if n <= 0 {
			return errors.New("a PC-value table holds a bad varint")
		}
		if u == 0 && !first {
			return nil
		}
		val += int32(-(uint32(u) & 1) ^ (uint32(u) >> 1))
		off += uint64(n)
		if _, n = binary.Uvarint(d[off:limit]); n <= 0 {
			return errors.New("a PC-value table holds a bad varint")
		}
		off += uint64(n)
		if err := f(val); err != nil {
			return err
		}
	}
}

// unnamed returns the bytes no symbol names in .rodata, .noptrdata and
// .data that only code and data own matches point at, through chains of
// pointers of any length: mostly string data, and the switch tables and
// static arrays that point at it. Bytes before the first item in a run,
// unnamed bytes in other sections, and the agents in [lo, hi) ranges skip
// are the rest's.
func unnamed(f *elf.File, syms []elf.Symbol, own func(string) bool, skip [][2]uint64) (uint64, error) {
	type span struct {
		lo, hi uint64
		b      []byte
		// Only these sections' unnamed bytes are split. Elsewhere, in
		// .go.type above all, they stay with the rest, and so do the
		// strings they point at.
		split bool
		// Whether the section can hold pointers: .noptrdata can't.
		ptrs bool
	}
	var gaps []span
	var strs span
	var strAt uint64
	type sym struct {
		elf.Symbol
		b    []byte
		ptrs bool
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
		ptrs := sec.Name != ".noptrdata"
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
				gaps = append(gaps, span{at, s.Value, d[at-sec.Addr : s.Value-sec.Addr], split, ptrs})
			}
			at = max(at, s.Value+s.Size)
			if s.Size > 0 && s.Value+s.Size <= sec.Addr+sec.Size {
				named = append(named, sym{s, d[s.Value-sec.Addr : s.Value-sec.Addr+s.Size], ptrs})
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
	gapAt := func(t uint64) int {
		i, found := slices.BinarySearchFunc(gaps, t, func(g span, t uint64) int {
			if g.hi <= t {
				return -1
			}
			if g.lo > t {
				return 1
			}
			return 0
		})
		if !found {
			return -1
		}
		return i
	}
	// Nothing may point into the agents, so none of their bytes start an
	// item, and no item before them runs into them.
	gap := func(t uint64) bool {
		for _, k := range skip {
			if t >= k[0] && t < k[1] {
				return false
			}
		}
		return gapAt(t) >= 0
	}
	// In .data only the words the GC bitmap marks hold pointers; the
	// others are integers that may look like them.
	data, edata, mask, err := dataPointers(f, syms)
	if err != nil {
		return 0, err
	}
	isPtr := func(a uint64) bool {
		i := (a - data) / 8
		return a < data || a >= edata || i < uint64(len(mask)) && mask[i]
	}
	var fences []uint64
	for _, k := range skip {
		g := gapAt(k[0])
		if g < 0 || k[1] > gaps[g].hi {
			return 0, fmt.Errorf("the agents at %#x-%#x are not in unnamed data", k[0], k[1])
		}
		fences = append(fences, k[0])
		if k[1] < gaps[g].hi {
			fences = append(fences, k[1])
		}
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
		if !s.ptrs {
			continue
		}
		mine := own(s.Name)
		for a := (s.Value + 7) &^ 7; a+8 <= s.Value+s.Size; a += 8 {
			if t := binary.LittleEndian.Uint64(s.b[a-s.Value:]); isPtr(a) && gap(t) {
				r.add(t, mine)
			}
		}
	}

	// Every pointer in unnamed bytes is a reference too, so an inner array
	// of a [][]string is an item of its own. The string data holds none.
	type ptr struct{ from, to uint64 }
	var ptrs []ptr
	starts := make([]uint64, 0, len(r)+len(gaps)+len(fences))
	for a := range r {
		starts = append(starts, a)
	}
	// An item nothing points at is the rest's, as the agents are.
	starts = append(starts, fences...)
	for _, g := range gaps {
		starts = append(starts, g.lo)
		if g.lo == strs.lo || !g.ptrs {
			continue
		}
		for p := (g.lo + 7) &^ 7; p+8 <= g.hi; p += 8 {
			if t := binary.LittleEndian.Uint64(g.b[p-g.lo:]); isPtr(p) && gap(t) {
				ptrs = append(ptrs, ptr{p, t})
				starts = append(starts, t)
			}
		}
	}
	slices.Sort(starts)
	starts = slices.Compact(starts)
	item := func(a uint64) int {
		i, found := slices.BinarySearch(starts, a)
		if !found {
			i--
		}
		return i
	}

	// An item is the converters' when something points at it, a chain of
	// pointers leads to it from code or named data, and everything that
	// points at it is the converters'. Ownership flows down the chains:
	// anything the rest points at, directly or through other unnamed bytes,
	// is the rest's.
	n := len(starts)
	rest, reached := make([]bool, n), make([]bool, n)
	var restQ, reachQ []int
	mark := func(m []bool, q *[]int, i int) {
		if !m[i] {
			m[i] = true
			*q = append(*q, i)
		}
	}
	for a, c := range r {
		i := item(a)
		mark(reached, &reachQ, i)
		if c[0] != c[1] {
			mark(rest, &restQ, i)
		}
	}
	pointedAt := make([]bool, n)
	for _, p := range ptrs {
		pointedAt[item(p.to)] = true
	}
	for i, a := range starts {
		if _, ok := r[a]; (!ok && !pointedAt[i]) || !gaps[gapAt(a)].split {
			mark(rest, &restQ, i)
		}
	}
	slices.SortFunc(ptrs, func(a, b ptr) int { return cmp.Compare(a.from, b.from) })
	out := make([][]int, n)
	for _, p := range ptrs {
		i := item(p.from)
		out[i] = append(out[i], item(p.to))
	}
	for _, q := range []struct {
		m []bool
		q []int
	}{{rest, restQ}, {reached, reachQ}} {
		for len(q.q) > 0 {
			i := q.q[len(q.q)-1]
			q.q = q.q[:len(q.q)-1]
			for _, j := range out[i] {
				mark(q.m, &q.q, j)
			}
		}
	}

	var owned uint64
	for i, a := range starts {
		if !reached[i] || rest[i] {
			continue
		}
		end := gaps[gapAt(a)].hi
		if i+1 < n {
			end = min(end, starts[i+1])
		}
		owned += end - a
	}
	return owned, nil
}

// dataPointers returns [runtime.data, runtime.edata) and, per 8-byte word of
// it, whether the word holds a pointer: the GC program runtime.gcdata, which
// the linker writes from each .data symbol's type and runtime/mbitmap.go's
// runGCProg reads. Its ops, from cmd/internal/gcprog:
//
//	00000000: stop
//	0nnnnnnn: n bits from the next (n+7)/8 bytes, low bit first
//	10000000 n c: repeat the last n bits c times; n, c are uvarints
//	1nnnnnnn c: repeat the last n bits c times; c is a uvarint
func dataPointers(f *elf.File, syms []elf.Symbol) (lo, hi uint64, mask []bool, err error) {
	data, ok1 := symbol(syms, "runtime.data")
	edata, ok2 := symbol(syms, "runtime.edata")
	gc, ok3 := symbol(syms, "runtime.gcdata")
	egc, ok4 := symbol(syms, "runtime.egcdata")
	if !ok1 || !ok2 || !ok3 || !ok4 || int(gc.Section) >= len(f.Sections) {
		return 0, 0, nil, errors.New("no runtime.data, runtime.edata, runtime.gcdata or runtime.egcdata symbol")
	}
	lo, hi = data.Value, edata.Value
	sec := f.Sections[gc.Section]
	if hi < lo || lo%8 != 0 || gc.Value < sec.Addr || egc.Value < gc.Value || egc.Value > sec.Addr+sec.Size {
		return 0, 0, nil, errors.New("runtime.data or runtime.gcdata is out of place")
	}
	d, err := sec.Data()
	if err != nil {
		return 0, 0, nil, err
	}
	p := d[gc.Value-sec.Addr : egc.Value-sec.Addr]
	// A last partial word is never a pointer: the linker counts whole words.
	words := int((hi - lo) / 8)
	bad := errors.New("runtime.gcdata is not a GC program for .data")
	uvarint := func() (int, bool) {
		v, n := binary.Uvarint(p)
		if n <= 0 || v > uint64(words) {
			return 0, false
		}
		p = p[n:]
		return int(v), true
	}
	for {
		if len(p) == 0 {
			return 0, 0, nil, bad
		}
		op := int(p[0])
		p = p[1:]
		n := op & 0x7f
		if op == 0 {
			break
		}
		if op&0x80 == 0 {
			if len(p) < (n+7)/8 || len(mask)+n > words {
				return 0, 0, nil, bad
			}
			for i := range n {
				mask = append(mask, p[i/8]>>(i%8)&1 != 0)
			}
			p = p[(n+7)/8:]
			continue
		}
		ok := true
		if n == 0 {
			n, ok = uvarint()
		}
		c, ok2 := uvarint()
		if !ok || !ok2 || n == 0 || n > len(mask) || c > (words-len(mask))/n {
			return 0, 0, nil, bad
		}
		for range n * c {
			mask = append(mask, mask[len(mask)-n])
		}
	}
	// The linker pads the program with zero bits to the end of .data.
	if len(mask) != words {
		return 0, 0, nil, fmt.Errorf("runtime.gcdata covers %d of the %d words of .data", len(mask), words)
	}
	return lo, hi, mask, nil
}
