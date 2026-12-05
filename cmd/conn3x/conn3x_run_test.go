// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunArgsFileSrc(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "app.conf")
	if err := os.WriteFile(src, []byte("port = 80\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.WriteFile(bin, []byte{0xff, 0xfe, 0}, 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	args, err := runArgs(ctx, "file", "conn3x_file", "src="+src+" path=/etc/app.conf mode=0644", false)
	if err != nil || args["content"].AsString() != "port = 80\n" || args["path"].AsString() != "/etc/app.conf" {
		t.Fatalf("args = %v, %v", args, err)
	}
	for raw, want := range map[string]string{
		"src=" + src + " content=x path=/a": "is given twice, or with src",
		"content=x src=" + src + " path=/a": "src or content, not both",
		"src=" + bin + " path=/a":           "isn't text",
		"src=/nope/x path=/a":               "src:",
	} {
		if _, err := runArgs(ctx, "file", "conn3x_file", raw, false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", raw, err, want)
		}
	}
	// Only file takes src.
	if _, err := runArgs(ctx, "line", "conn3x_line", "src="+src+" path=/a", false); err == nil {
		t.Error("line took src")
	}
}

// A missing required argument stops before any host, as Ansible's
// "missing required arguments" does, instead of reaching the provider as
// null and panicking (#1823).
func TestRunArgsRequired(t *testing.T) {
	for raw, want := range map[string]string{
		"state=present":  "package needs name",
		"":               "package needs name",
		"name=htop":      "",
		"name={{ pkg }}": "",
	} {
		_, err := runArgs(context.Background(), "package", "conn3x_package", raw, false)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: err = %v, want %q", raw, err, want)
		}
	}
	if _, err := runArgs(context.Background(), "service", "conn3x_service", "state=started", false); err == nil || !strings.Contains(err.Error(), "service needs name") {
		t.Errorf("service without name: %v", err)
	}
	// Every missing one is named, joined with "and", since all are needed.
	if _, err := runArgs(context.Background(), "alternatives", "conn3x_alternatives", "", false); err == nil || !strings.Contains(err.Error(), "alternatives needs name and path, such as -a 'name=... path=...'") {
		t.Errorf("alternatives without name and path: %v", err)
	}
	if _, err := runArgs(context.Background(), "windows_iis_site", "conn3x_windows_iis_site", `name=www physical_path=C:\sites\www`, false); err == nil || !strings.Contains(err.Error(), "needs a binding block") {
		t.Errorf("windows_iis_site without a binding: %v", err)
	}
}
