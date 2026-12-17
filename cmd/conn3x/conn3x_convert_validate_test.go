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

// A playbook's role whose default is a secret, left out of the role's
// circuit, passes init and validate: the root declares a sensitive
// variable for it and passes it to the module call, and no file holds the
// secret (#2190).
func TestConvertRoleSecretDefaultValidates(t *testing.T) {
	dir := t.TempDir()
	for p, src := range map[string]string{
		"site.yml":                    "- hosts: all\n  roles:\n    - role: web\n",
		"roles/web/defaults/main.yml": "db_password: hunter2\n",
		"roles/web/tasks/main.yml":    "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ db_password }}\"}\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, p), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "out")
	var stdout, stderr bytes.Buffer
	if code := runConvert(filepath.Join(dir, "site.yml"), "", filepath.Join(out, "main.tf"), false, &stdout, &stderr); code != 0 {
		t.Fatalf("convert exited %d: %s", code, stderr.String())
	}
	main, err := os.ReadFile(filepath.Join(out, "main.tf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(main), "db_password = var.web_db_password") {
		t.Errorf("the module isn't passed the secret:\n%s", main)
	}
	if err := filepath.WalkDir(out, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err == nil && bytes.Contains(b, []byte("hunter2")) {
			t.Errorf("%s holds the secret:\n%s", p, b)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	validates(t, out)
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
