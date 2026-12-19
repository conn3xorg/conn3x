// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package ansible

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO under vars/ or templates/ doesn't hold the converter, and counts
// as a file it can't read, so it withholds what it could tie (#2220).
func TestFIFONoHang(t *testing.T) {
	for name, tc := range map[string]struct{ fifo, task string }{
		"vars":      {"vars/b.yml", "- include_vars: b.yml\n"},
		"vars walk": {"vars/Debian.yml", "- include_vars: \"{{ ansible_os_family }}.yml\"\n"},
		"template":  {"templates/t.j2", "- name: t\n  no_log: true\n  template: {src: t.j2, dest: /etc/x}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, map[string]string{"defaults/main.yml": "seed: ZZS1\n",
				"tasks/main.yml": tc.task + "- name: l\n  lineinfile: {path: /etc/x, line: \"pw={{ seed }}\"}\n",
				"vars/main.yml":  "", "templates/other.j2": ""})
			if err := syscall.Mkfifo(filepath.Join(dir, tc.fifo), 0o644); err != nil {
				t.Fatal(err)
			}
			done := make(chan Result, 1)
			go func() {
				res, err := ConvertRole(dir)
				if err != nil {
					t.Error(err)
				}
				done <- res
			}()
			select {
			case res := <-done:
				leaks(t, res, "ZZS")
			case <-time.After(30 * time.Second):
				t.Fatal("the converter waited on the FIFO")
			}
		})
	}
}

// A FIFO among an inventory's group_vars or host_vars, or given as the
// inventory or the playbook, doesn't hold the converter either (#2220).
func TestFIFOInventoryNoHang(t *testing.T) {
	for name, fifo := range map[string]string{"group_vars": "group_vars/all.yml", "host_vars": "host_vars/h1.yml",
		"group_vars dir": "group_vars/all/x.yml", "inventory": "fifo.yml", "playbook": "site2.yml"} {
		t.Run(name, func(t *testing.T) {
			dir := writeRole(t, map[string]string{"hosts.yml": "all:\n  hosts: {h1: {}}\n", "site.yml": "- hosts: all\n  tasks: []\n",
				"group_vars/other.yml": "", "group_vars/all/y.yml": "", "host_vars/h2.yml": ""})
			if err := syscall.Mkfifo(filepath.Join(dir, fifo), 0o644); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				switch name {
				case "inventory":
					_, _ = ReadInventory(filepath.Join(dir, fifo))
				case "playbook":
					_, _ = Convert(filepath.Join(dir, fifo))
				default:
					_, _ = ReadInventory(filepath.Join(dir, "hosts.yml"))
				}
			}()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("the converter waited on the FIFO")
			}
		})
	}
}
