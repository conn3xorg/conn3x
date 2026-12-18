// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// zfsVars fill testdata/zfs_dataset.
type zfsVars struct {
	Host, Port, KeyFile, KnownHosts, Pool string
	Compression, Case                     string
	Present, Child, Force                 bool
}

// zfsBox is a host with the ZFS kernel module, which a container can't
// load, so this test runs against one someone started by hand: a VM with
// zfsutils-linux, reached as root over SSH. Set CONN3X_E2E_ZFS to
// host:port and CONN3X_E2E_ZFS_KEY to a private key root takes. The test
// makes a pool on a file in /var/tmp, and destroys it after.
func zfsBox(t *testing.T) (zfsVars, func(string) (string, error)) {
	t.Helper()
	addr, key := os.Getenv("CONN3X_E2E_ZFS"), os.Getenv("CONN3X_E2E_ZFS_KEY")
	if addr == "" || key == "" {
		t.Skip("set CONN3X_E2E_ZFS=host:port and CONN3X_E2E_ZFS_KEY to run against a host with zfsutils-linux")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	known := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(known, []byte(run(t, "ssh-keyscan", "-p", port, "-t", "ed25519,rsa", host)), 0o600); err != nil {
		t.Fatal(err)
	}
	sh := func(cmd string) (string, error) {
		out, err := exec.Command("ssh", "-p", port, "-i", key, "-o", "UserKnownHostsFile="+known, "-o", "BatchMode=yes",
			"-o", "ConnectTimeout=10", "root@"+host, cmd).CombinedOutput()
		return string(out), err
	}
	v := zfsVars{Host: host, Port: port, KeyFile: key, KnownHosts: known, Pool: "c3xe2e"}
	img := "/var/tmp/conn3x-e2e-zfs.img"
	if out, err := sh("! zpool list " + v.Pool + " >/dev/null 2>&1 && truncate -s 512M " + img + " && zpool create " + v.Pool + " " + img); err != nil {
		t.Fatalf("making the pool %s on %s (is one left from an earlier run?): %v\n%s", v.Pool, img, err, out)
	}
	t.Cleanup(func() {
		if out, err := sh("zpool destroy " + v.Pool + "; rm -f " + img); err != nil {
			t.Logf("cleaning up: %v\n%s", err, out)
		}
	})
	return v, sh
}

func TestZFSDataset(t *testing.T) {
	v, sh := zfsBox(t)
	must := func(cmd string) string {
		t.Helper()
		out, err := sh(cmd)
		if err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, out)
		}
		return strings.TrimSpace(out)
	}
	ds := v.Pool + "/data"
	exists := func(name string) bool { _, err := sh("zfs list -H -o name " + name); return err == nil }
	w := newWorkdir(t, "zfs_dataset")
	apply := func(v zfsVars) (string, int) {
		w.writeAs("main.circuit.hcl", v)
		return w.conn3x("apply", "-auto-approve", "-no-color")
	}
	clean := func(v zfsVars) {
		t.Helper()
		w.writeAs("main.circuit.hcl", v)
		if out, code := w.conn3x("plan", "-detailed-exitcode", "-no-color"); code != 0 {
			t.Fatalf("plan after apply exited %d:\n%s", code, out)
		}
	}

	v.Present, v.Compression, v.Case = true, "lz4", "sensitive"
	w.writeAs("main.circuit.hcl", v)
	w.mustConn3x("init", "-no-color")
	if out, code := apply(v); code != 0 {
		t.Fatalf("create exited %d:\n%s", code, out)
	}
	if got := must("zfs get -H -o property,value,source compression,recordsize " + ds); got != "compression\tlz4\tlocal\nrecordsize\t1M\tlocal" {
		t.Fatalf("after create:\n%s", got)
	}
	clean(v)

	// A property changes in place.
	v.Compression = "zstd"
	if out, code := apply(v); code != 0 || must("zfs get -H -o value compression "+ds) != "zstd" {
		t.Fatalf("a new compression exited %d:\n%s", code, out)
	}
	clean(v)

	// A child inherits the parent's compression, so changing the parent
	// plans no change for the child.
	v.Child = true
	if out, code := apply(v); code != 0 {
		t.Fatalf("the child exited %d:\n%s", code, out)
	}
	clean(v)
	v.Compression = "lz4"
	w.writeAs("main.circuit.hcl", v)
	out := w.mustConn3x("plan", "-no-color")
	// Refreshing names both; only a "# resource" header is a planned change.
	if !strings.Contains(out, "# conn3x_zfs_dataset.zfs__data") || strings.Contains(out, "# conn3x_zfs_dataset.zfs__child") {
		t.Fatalf("a parent's change shows on the child:\n%s", out)
	}
	if out, code := apply(v); code != 0 || must("zfs get -H -o value,source compression "+ds+"/child") != "lz4\tinherited from "+ds {
		t.Fatalf("the parent's change exited %d:\n%s", code, out)
	}
	clean(v)

	// A property zfs sets only at create is refused, not remade.
	v.Case = "mixed"
	if out, code := apply(v); code == 0 || !strings.Contains(out, "only when it makes the dataset") {
		t.Fatalf("a create-only change exited %d:\n%s", code, out)
	}
	if got := must("zfs get -H -o value casesensitivity " + ds); got != "sensitive" {
		t.Fatalf("casesensitivity is %s", got)
	}
	v.Case = "sensitive"
	clean(v)

	// Removed without force, both stay.
	v.Present = false
	if out, code := apply(v); code != 0 || !exists(ds) || !exists(ds+"/child") {
		t.Fatalf("removal without force exited %d, or destroyed:\n%s", code, out)
	}

	// Taken back with force, then removed: a snapshot stops it, and once
	// that's gone both are destroyed, the child first.
	v.Present, v.Force = true, true
	if out, code := apply(v); code != 0 {
		t.Fatalf("adopting exited %d:\n%s", code, out)
	}
	clean(v)
	must("zfs snapshot " + ds + "/child@keep")
	v.Present = false
	if out, code := apply(v); code == 0 || !strings.Contains(out, ds+"/child@keep") || !exists(ds+"/child") {
		t.Fatalf("removal with a snapshot exited %d:\n%s", code, out)
	}
	must("zfs destroy " + ds + "/child@keep")
	if out, code := apply(v); code != 0 || exists(ds) {
		t.Fatalf("removal with force exited %d, or left it:\n%s", code, out)
	}
}
