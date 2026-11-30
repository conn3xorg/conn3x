// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// A command task's line, with what a shell would read in it and role
// defaults, gives the program the argv Ansible's shlex.split gives it, byte
// for byte. A caller's value holding '; touch /tmp/pwned; ' is one argument
// and runs nothing, and where Ansible would split it the plan stops.
func TestConvertRoleCommandWords(t *testing.T) {
	_, here, _, _ := runtime.Caller(0)
	role := filepath.Join(filepath.Dir(here), "..", "..", "internal", "conn3x", "convert", "ansible", "testdata", "role", "command_words")
	h := startHost(t, "rocky10")
	w := newWorkdir(t, "convert_command_words")
	if out, code := w.conn3x("convert", "ansible", "-role", role, "-out", "circuit-command-words"); code != 0 || !strings.Contains(out, "Converted all 2 tasks.") {
		t.Fatalf("convert exited %d:\n%s", code, out)
	}
	type vars struct{ Port, Key, KnownHosts, Word, Phrase string }
	evil := "'; touch /tmp/pwned; '"
	fixed := []string{"a", "b  c", "d;e", "*.conf", "|", ">", "$", "x y", `q"uo\te`, "#", "if"}
	h.exec("", "touch", "/root/a.conf")
	for _, tc := range []struct{ word, phrase string }{
		{"plain-word", "a phrase"},
		{"plain-word", evil},
	} {
		h.exec("", "rm", "-f", "/tmp/command-words-args")
		w.write(vars{h.port, h.keyFile, h.knownHosts, strconv.Quote(tc.word), strconv.Quote(tc.phrase)})
		w.mustConn3x("init", "-no-color")
		w.mustConn3x("apply", "-auto-approve", "-no-color")
		want := strings.Join(append(fixed, tc.word, tc.phrase, `it is "quoted"`), "\x00") + "\x00"
		if got := h.exec("", "cat", "/tmp/command-words-args"); got != want {
			t.Fatalf("phrase %q: argv %q, want %q", tc.phrase, got, want)
		}
	}
	w.write(vars{h.port, h.keyFile, h.knownHosts, strconv.Quote(evil), strconv.Quote("a phrase")})
	if out, code := w.conn3x("plan", "-no-color"); code == 0 || !strings.Contains(out, "command_words_word goes in a command's argument, so it must be one word") {
		t.Fatalf("plan with a word Ansible would split exited %d:\n%s", code, out)
	}
	if got := h.exec("", "sh", "-c", "test -e /tmp/pwned && echo pwned; true"); got != "" {
		t.Fatalf("host has /tmp/pwned")
	}
}
