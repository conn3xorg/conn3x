// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build unix

package puppet

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO as hiera.yaml, environment.conf or a data file doesn't hold the
// converter (#2220).
func TestHieraFIFONoHang(t *testing.T) {
	for _, fifo := range []string{"hiera.yaml", "environment.conf", "data/common.yaml"} {
		t.Run(fifo, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "data"), 0o755); err != nil {
				t.Fatal(err)
			}
			if fifo != "hiera.yaml" {
				if err := os.WriteFile(filepath.Join(dir, "hiera.yaml"), []byte("version: 5\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := syscall.Mkfifo(filepath.Join(dir, fifo), 0o644); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = ConvertHiera(dir)
			}()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("the converter waited on the FIFO")
			}
		})
	}
}
