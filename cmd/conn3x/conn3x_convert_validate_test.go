// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A circuit converted with -pillar reads host data through
// provider::conn3x::hostdata, so init and validate pass on it only when it
// names conn3x in required_providers.
func TestConvertSaltPillarValidates(t *testing.T) {
	pil, err := filepath.Abs("../../internal/conn3x/convert/salt/testdata/pillar")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	if code := runConvertSalt(filepath.Join(pil, "states"), "", filepath.Join(pil, "roster"), filepath.Join(pil, "pillar"), filepath.Join(dir, "main.tf"), &out, &errOut); code != 0 {
		t.Fatalf("convert exited %d: %s", code, errOut.String())
	}
	validates(t, dir)
}

// validates runs conn3x init and validate in dir.
func validates(t *testing.T, dir string) {
	t.Helper()
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	t.Setenv("TF_IN_AUTOMATION", "1")
	t.Setenv("CHECKPOINT_DISABLE", "1")
	t.Setenv("TF_CLI_CONFIG_FILE", "")
	var got strings.Builder
	oldOut, oldArgs, oldCommands := stdout, os.Args, commands
	stdout = &got
	t.Cleanup(func() { stdout, os.Args, commands = oldOut, oldArgs, oldCommands })
	for _, cmd := range []string{"init", "validate"} {
		os.Args = []string{"conn3x", cmd, "-no-color"}
		commands = nil
		legacyOut := unitStdout(t)
		if code := realMain(); code != 0 {
			t.Fatalf("conn3x %s exited %d:\n%s%s", cmd, code, got.String(), legacyOut())
		}
	}
}

// A chef-repo's nodes, converted with host data and a node address to
// set, and run lists, one reading data bags, pass init and validate.
func TestConvertChefRepoValidates(t *testing.T) {
	repo, err := filepath.Abs("../../internal/conn3x/convert/chef/testdata")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"", filepath.Join(repo, "nodes")}, {"role[outer]", ""}, {"recipe[bags]", ""}} {
		dir := t.TempDir()
		var out, errOut bytes.Buffer
		if code := runConvertChefRepo(repo, "", c[0], c[1], "prod", "", filepath.Join(dir, "main.tf"), &out, &errOut); code != 0 {
			t.Fatalf("convert exited %d: %s", code, errOut.String())
		}
		validates(t, dir)
	}
}

// A converted Chef recipe passes init and validate, with steps or with
// none.
func TestConvertChefValidates(t *testing.T) {
	books, err := filepath.Abs("../../internal/conn3x/convert/chef/testdata/cookbooks")
	if err != nil {
		t.Fatal(err)
	}
	// lib has a library, so no recipe converts and the circuit has no steps.
	lib := filepath.Join(t.TempDir(), "lib")
	for p, src := range map[string]string{"metadata.rb": "name 'lib'\n", "recipes/default.rb": "package 'git'\n", "libraries/x.rb": "x\n"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(lib, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(lib, p), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The checkout cookbook leaves one resource for review, and exits 3.
	for _, c := range []struct{ book, recipe string }{
		{filepath.Join(books, "web"), ""}, {filepath.Join(books, "order"), ""}, {lib, ""}, {filepath.Join(books, "cron"), ""},
		{filepath.Join(books, "repos"), "repos::apt"}, {filepath.Join(books, "repos"), "repos::yum"}, {filepath.Join(books, "checkout"), ""},
		// attrs has a conn3x_host data source and steps with a when.
		{filepath.Join(books, "attrs"), ""},
	} {
		book := c.book
		dir := t.TempDir()
		var out, errOut bytes.Buffer
		if code := runConvertChef(book, c.recipe, "", filepath.Join(dir, "main.tf"), &out, &errOut); code != 0 && (book != lib && !strings.HasSuffix(book, "checkout") || code != 3) {
			t.Fatalf("convert exited %d: %s", code, errOut.String())
		}
		validates(t, dir)
	}
}
