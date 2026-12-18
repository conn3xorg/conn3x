// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package storage

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// zfsStub is a zfs that keeps one dataset's properties in $STUB_DIR/props,
// as zfs get -H -p prints them, and logs every call. STUB_ZFS_FAIL makes
// every call print it and fail; STUB_GET_OUT, when set, is what get prints,
// with STUB_GET_RC. zfs set refuses --, as zfs before 2.2 does.
const zfsStub = `#!/bin/sh
printf '%s\n' "$*" >> "$STUB_DIR/log"
[ -z "${STUB_ZFS_FAIL:-}" ] || { printf '%s\n' "$STUB_ZFS_FAIL" >&2; exit "${STUB_ZFS_RC:-1}"; }
eval "name=\${$#}"
p=$STUB_DIR/props
put() { awk -F'\t' -v k="$1" '$1 != k' "$p.new" > "$p.tmp" && mv "$p.tmp" "$p.new" && printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$p.new"; }
case $1 in
get)
  [ -z "${STUB_GET_OUT+x}" ] || { printf '%s' "$STUB_GET_OUT"; exit "${STUB_GET_RC:-0}"; }
  [ -f "$p" ] || { echo "cannot open '$name': dataset does not exist" >&2; exit 1; }
  cat "$p" ;;
create)
  [ -z "${STUB_NO_PARENT:-}" ] || { echo "cannot create '$name': parent does not exist" >&2; exit 1; }
  printf '%s\n' "${STUB_DEFAULTS:-compression	off	default}" > "$p.new"
  put type filesystem -
  shift
  while [ $# -gt 0 ]; do
    case $1 in
    -V) put type volume -; put volsize "$2" local; shift 2 ;;
    -o) put "${2%%=*}" "${2#*=}" local; shift 2 ;;
    --) shift ;;
    *) [ $# -eq 1 ] || { echo "stub: create got $1" >&2; exit 2; }; shift ;;
    esac
  done
  mv "$p.new" "$p" ;;
set)
  [ "$2" != -- ] || { echo "cannot open '--': invalid character '-' in name" >&2; exit 1; }
  k=${2%%=*}
  case " casesensitivity encryption keyformat normalization pbkdf2iters utf8only volblocksize " in *" $k "*) echo "cannot set property for '$name': '$k' is readonly" >&2; exit 1 ;; esac
  cat "$p" > "$p.new" && put "$k" "${2#*=}" local && mv "$p.new" "$p" ;;
list)
  printf '%s\n' "$name"
  [ -z "${STUB_KIDS:-}" ] || printf '%s\n' "$STUB_KIDS" ;;
destroy)
  case " $* " in *" -r "*|*" -R "*|*" -f "*) echo "stub: destroy got a recursive or forced flag" >&2; exit 2 ;; esac
  [ -z "${STUB_BUSY:-}" ] || { echo "cannot unmount '/$name': pool or dataset is busy" >&2; exit 1; }
  rm -f "$p" ;;
*) echo "stub: zfs $1" >&2; exit 2 ;;
esac
`

func newZFSHost(t *testing.T, withZFS bool, env ...string) *stubHost {
	dir := t.TempDir()
	for _, tool := range []string{"sh", "id", "awk", "cat", "mv", "rm"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("no %s here", tool)
		}
		if err := os.Symlink(p, filepath.Join(dir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	if withZFS {
		if err := os.WriteFile(filepath.Join(dir, "zfs"), []byte(zfsStub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return &stubHost{dir: dir, env: env}
}

func (h *stubHost) zfsLog() string {
	b, _ := os.ReadFile(filepath.Join(h.dir, "log"))
	return string(b)
}

func (h *stubHost) zfsProps(t *testing.T, content string) {
	if err := os.WriteFile(filepath.Join(h.dir, "props"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (h *stubHost) created() bool { return strings.Contains(h.zfsLog(), "create ") }

// zfs that's missing, broken or answering in any other words never reads
// as a dataset to make, so nothing is created.
func TestZFSFailuresNeverCreate(t *testing.T) {
	d := Dataset{Name: "tank/data", Properties: map[string]string{"compression": "lz4"}}
	for name, c := range map[string]struct {
		zfs  bool
		env  []string
		want string
	}{
		"zfs missing":          {want: "zfs isn't installed"},
		"module not loaded":    {zfs: true, env: []string{"STUB_ZFS_FAIL=The ZFS modules are not loaded.\nTry running '/sbin/modprobe zfs' as root to load them."}, want: "modules are not loaded"},
		"permission denied":    {zfs: true, env: []string{"STUB_ZFS_FAIL=cannot open 'tank/data': permission denied"}, want: "permission denied"},
		"another exit status":  {zfs: true, env: []string{"STUB_ZFS_FAIL=cannot open 'tank/data': dataset does not exist", "STUB_ZFS_RC=2"}, want: "dataset does not exist"},
		"another dataset":      {zfs: true, env: []string{"STUB_ZFS_FAIL=cannot open 'tank': dataset does not exist"}, want: "cannot open 'tank'"},
		"garbage":              {zfs: true, env: []string{"STUB_GET_OUT=all good here\n"}, want: "isn't property, value and source"},
		"nothing at all":       {zfs: true, env: []string{"STUB_GET_OUT="}, want: "isn't property, value and source"},
		"a crash with nothing": {zfs: true, env: []string{"STUB_GET_OUT=", "STUB_GET_RC=139"}, want: "exit status 139"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newZFSHost(t, c.zfs, c.env...)
			err := ApplyDataset(ctx, h, d)
			if err == nil || !strings.Contains(err.Error(), c.want) || h.created() {
				t.Errorf("apply: %v, log:\n%s", err, h.zfsLog())
			}
		})
	}
}

// "dataset does not exist", exactly, makes it, and the read after sees it;
// a missing parent is zfs's error, never -p.
func TestZFSStubbedCreateAndSet(t *testing.T) {
	h := newZFSHost(t, true)
	d := Dataset{Name: "tank/data", Properties: map[string]string{"compression": "lz4", "com.example:note": "two  spaces\tand a tab"}}
	if err := ApplyDataset(ctx, h, d); err != nil {
		t.Fatalf("create: %v\n%s", err, h.zfsLog())
	}
	if log := h.zfsLog(); !strings.Contains(log, "create -o com.example:note=two  spaces\tand a tab -o compression=lz4 -- tank/data") || strings.Contains(log, "create -p") {
		t.Errorf("log:\n%s", log)
	}
	a, err := ReadDataset(ctx, h, d)
	if err != nil || !d.InSync(a) {
		t.Fatalf("after: %+v %v", a, err)
	}
	// An inherited value for a property it sets is drift, and gets set,
	// with no -- for zfs set.
	h.zfsProps(t, "type\tfilesystem\t-\ncompression\tlz4\tinherited from tank\ncom.example:note\ttwo  spaces\tand a tab\tlocal\natime\ton\tdefault\n")
	if a, _ := ReadDataset(ctx, h, d); d.InSync(a) {
		t.Error("an inherited compression is in sync")
	}
	if err := ApplyDataset(ctx, h, d); err != nil {
		t.Fatalf("set: %v\n%s", err, h.zfsLog())
	}
	if log := h.zfsLog(); !strings.Contains(log, "set compression=lz4 tank/data\n") || strings.Contains(log, "set atime") {
		t.Errorf("log:\n%s", log)
	}
	h = newZFSHost(t, true, "STUB_NO_PARENT=1")
	if err := ApplyDataset(ctx, h, Dataset{Name: "tank/a/b"}); err == nil || !strings.Contains(err.Error(), "parent does not exist") {
		t.Errorf("no parent: %v", err)
	}
}

// A value zfs keeps in other words fails the apply with what zfs reports,
// rather than planning a change forever.
func TestZFSStubbedReadBack(t *testing.T) {
	h := newZFSHost(t, true)
	h.zfsProps(t, "type\tfilesystem\t-\ncompression\toff\tdefault\n")
	// The stub keeps what it's given, so make it keep something else.
	stub := filepath.Join(h.dir, "zfs")
	b, _ := os.ReadFile(stub)
	if err := os.WriteFile(stub, []byte(strings.Replace(string(b), `put "$k" "${2#*=}" local`, `put "$k" lz4 local`, 1)), 0o755); err != nil {
		t.Fatal(err)
	}
	err := ApplyDataset(ctx, h, Dataset{Name: "tank/data", Properties: map[string]string{"compression": "LZ4"}})
	if err == nil || !strings.Contains(err.Error(), `zfs reports compression="lz4" (local), not "LZ4"`) {
		t.Errorf("apply: %v", err)
	}
}

func TestZFSStubbedCreateOnlyRefused(t *testing.T) {
	h := newZFSHost(t, true)
	h.zfsProps(t, "type\tfilesystem\t-\ncasesensitivity\tsensitive\t-\ncompression\toff\tdefault\n")
	d := Dataset{Name: "tank/data", Properties: map[string]string{"casesensitivity": "insensitive", "compression": "lz4"}}
	err := ApplyDataset(ctx, h, d)
	if err == nil || !strings.Contains(err.Error(), "casesensitivity=sensitive, not insensitive") || strings.Contains(h.zfsLog(), "set ") || strings.Contains(h.zfsLog(), "destroy") {
		t.Errorf("apply: %v, log:\n%s", err, h.zfsLog())
	}
	d.Properties["casesensitivity"] = "sensitive"
	if err := ApplyDataset(ctx, h, d); err != nil {
		t.Errorf("the same value: %v", err)
	}
}

func TestZFSStubbedDestroy(t *testing.T) {
	props := "type\tfilesystem\t-\ncompression\toff\tdefault\n"
	d := Dataset{Name: "tank/data"}
	// Without force, nothing runs at all.
	h := newZFSHost(t, true)
	h.zfsProps(t, props)
	if err := DestroyDataset(ctx, h, d); err != nil || h.zfsLog() != "" {
		t.Errorf("without force: %v, log:\n%s", err, h.zfsLog())
	}
	d.Force = true
	for name, kids := range map[string]string{
		"a child":    "tank/data/child",
		"a snapshot": "tank/data@daily",
		"a bookmark": "tank/data#mark",
	} {
		h := newZFSHost(t, true, "STUB_KIDS="+kids)
		h.zfsProps(t, props)
		err := DestroyDataset(ctx, h, d)
		if err == nil || !strings.Contains(err.Error(), kids) || !strings.Contains(err.Error(), "never with -r or -R") || strings.Contains(h.zfsLog(), "destroy") {
			t.Errorf("%s: %v, log:\n%s", name, err, h.zfsLog())
		}
	}
	h = newZFSHost(t, true, "STUB_BUSY=1")
	h.zfsProps(t, props)
	if err := DestroyDataset(ctx, h, d); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Errorf("busy: %v", err)
	}
	h = newZFSHost(t, true, "STUB_ZFS_FAIL=The ZFS modules are not loaded.")
	if err := DestroyDataset(ctx, h, d); err == nil || strings.Contains(h.zfsLog(), "destroy") {
		t.Errorf("no module: %v", err)
	}
	h = newZFSHost(t, true)
	h.zfsProps(t, props)
	if err := DestroyDataset(ctx, h, d); err != nil || !strings.Contains(h.zfsLog(), "destroy -- tank/data\n") {
		t.Errorf("with force: %v, log:\n%s", err, h.zfsLog())
	}
	if _, err := os.Stat(filepath.Join(h.dir, "props")); err == nil {
		t.Error("still there")
	}
	// Gone already is done.
	if err := DestroyDataset(ctx, h, d); err != nil {
		t.Errorf("again: %v", err)
	}
}
