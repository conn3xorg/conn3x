// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Command sizebudget prints how many bytes of a linux ELF conn3x the
// converters own, and how many more the rest of it loads than tofu does.
// scripts/size-budget.sh builds both binaries and checks the numbers.
//
//	go run ./internal/conn3x/sizebudget -skip AGENT_BYTES conn3x tofu
//
// Sizes are sums of loaded sections, not file sizes, so page rounding never
// moves them. Bytes the symbol table names go to their package. Go's function
// tables (.gopclntab, go:func.* included) name no package, so the converters
// get their share of the code in .text: per function, those tables track
// code size. Bytes nothing names, mostly type descriptors and string data,
// stay with the rest; splitting them by code share too moved the rest more
// across converter PRs (#2081, #2088, #2106), not less.
package main

import (
	"debug/elf"
	"flag"
	"fmt"
	"os"
	"regexp"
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

// measure returns the bytes the ELF binary at path loads, less skip, and how
// many of them belong to symbols own matches, with their code's share of
// .gopclntab.
func measure(path string, skip uint64, own func(string) bool) (total, owned uint64, err error) {
	f, err := elf.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	syms, err := f.Symbols()
	if err != nil {
		return 0, 0, fmt.Errorf("%s: %w (built with -s?)", path, err)
	}
	var named, text, ownText, pcln uint64
	for _, s := range f.Sections {
		if s.Flags&elf.SHF_ALLOC != 0 && s.Type != elf.SHT_NOBITS {
			total += s.Size
		}
		if s.Name == ".gopclntab" {
			pcln = s.Size
		}
	}
	if total < skip {
		return 0, 0, fmt.Errorf("%s loads %d bytes, fewer than the %d to skip", path, total, skip)
	}
	total -= skip
	for _, s := range syms {
		if int(s.Section) >= len(f.Sections) {
			continue
		}
		sec := f.Sections[s.Section]
		// .gopclntab is all function metadata; its go:func.* symbol is not
		// any one package's, so the whole section is split by code share.
		if sec.Flags&elf.SHF_ALLOC == 0 || sec.Type == elf.SHT_NOBITS || sec.Name == ".gopclntab" {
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
	if named+pcln > total || text == 0 {
		return 0, 0, fmt.Errorf("%s: symbols name %d of %d loaded bytes, %d of them code", path, named, total, text)
	}
	return total, owned + pcln*ownText/text, nil
}
