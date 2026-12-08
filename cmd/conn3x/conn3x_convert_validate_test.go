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
