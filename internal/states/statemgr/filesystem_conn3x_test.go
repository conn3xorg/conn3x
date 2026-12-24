// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package statemgr

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zclconf/go-cty/cty"

	"github.com/opentofu/opentofu/internal/encryption"
	"github.com/opentofu/opentofu/internal/states"
	"github.com/opentofu/opentofu/internal/states/statefile"
)

func conn3xState(marker string) *states.State {
	s := states.NewState()
	s.RootModule().SetOutputValue("marker", cty.StringVal(marker), false, "")
	return s
}

func conn3xMarker(t *testing.T, s *states.State) string {
	t.Helper()
	if s == nil {
		return "<nil>"
	}
	o := s.RootModule().OutputValues["marker"]
	if o == nil {
		return "<none>"
	}
	return o.Value.AsString()
}

// conn3xWarnings captures recovery warnings for the test.
func conn3xWarnings(t *testing.T) *[]string {
	var got []string
	old := conn3xWarn
	conn3xWarn = func(msg string) { got = append(got, msg) }
	conn3xWarned.Clear()
	t.Cleanup(func() { conn3xWarn = old })
	return &got
}

func conn3xWriteFile(t *testing.T, path, lineage string, serial uint64, marker string) {
	t.Helper()
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	if err := statefile.Write(statefile.New(conn3xState(marker), lineage, serial), fh, encryption.StateEncryptionDisabled()); err != nil {
		t.Fatal(err)
	}
}

func conn3xSidecars(t *testing.T, path string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	re := conn3xSidecarPattern(path)
	for _, e := range entries {
		if re.MatchString(e.Name()) {
			out = append(out, filepath.Join(filepath.Dir(path), e.Name()))
		}
	}
	return out
}

func conn3xSidecarPath(t *testing.T, path string) string {
	t.Helper()
	name, err := conn3xSidecarName(path)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func conn3xPersist(t *testing.T, path string, marker string) error {
	t.Helper()
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	ls.SetBackupPath(path + ".backup")
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := ls.WriteState(conn3xState(marker)); err != nil {
		t.Fatal(err)
	}
	return ls.PersistState(t.Context(), nil)
}

func conn3xRead(t *testing.T, path string) *states.State {
	t.Helper()
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	ls.SetBackupPath(path + ".backup")
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	return ls.State()
}

func TestConn3xFilesystem_crashBetweenTruncateAndWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := conn3xPersist(t, path, "one"); err != nil {
		t.Fatal(err)
	}

	old := conn3xWriteState
	conn3xWriteState = func(*os.File, []byte) error { return errors.New("killed") }
	err := conn3xPersist(t, path, "two")
	conn3xWriteState = old
	if err == nil || !strings.Contains(err.Error(), "killed") {
		t.Fatalf("want the injected error, got %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() != 0 {
		t.Fatalf("state file should be left empty by the injected crash: %v %v", fi, err)
	}
	side := conn3xSidecars(t, path)
	if len(side) != 1 {
		t.Fatalf("want one sidecar kept, got %v", side)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(side[0]); fi.Mode().Perm() != 0o600 {
			t.Fatalf("sidecar mode %v, want 0600", fi.Mode().Perm())
		}
	}

	warns := conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "two" {
		t.Fatalf("recovered %q, want two", got)
	}
	if len(*warns) != 1 || !strings.Contains((*warns)[0], side[0]) {
		t.Fatalf("want one warning naming %s, got %q", side[0], *warns)
	}

	// The next write replaces the file and removes the sidecar.
	if err := conn3xPersist(t, path, "three"); err != nil {
		t.Fatal(err)
	}
	if s := conn3xSidecars(t, path); len(s) != 0 {
		t.Fatalf("sidecar left after a good write: %v", s)
	}
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "three" {
		t.Fatalf("read %q, want three", got)
	}
}

func TestConn3xFilesystem_normalWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 1, "one")
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := conn3xPersist(t, path, "two"); err != nil {
		t.Fatal(err)
	}
	if s := conn3xSidecars(t, path); len(s) != 0 {
		t.Fatalf("sidecar left after a good write: %v", s)
	}
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "two" {
		t.Fatalf("read %q, want two", got)
	}
	if runtime.GOOS == "windows" {
		return
	}
	for _, p := range []string{path, path + ".backup"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v, want 0600", p, fi.Mode().Perm())
		}
	}
}

func TestConn3xFilesystem_backupUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 1, "same")
	if err := conn3xPersist(t, path, "same"); err != nil {
		t.Fatal(err)
	}
	ls := NewFilesystem(path+".backup", encryption.StateEncryptionDisabled())
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatalf("an unchanged write should still leave a backup: %s", err)
	}
	if got := conn3xMarker(t, ls.State()); got != "same" {
		t.Fatalf("backup %q, want same", got)
	}
}

// conn3xTouch sets name's modification time to path's, moved by d.
func conn3xTouch(t *testing.T, name, path string, d time.Duration) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	mt := fi.ModTime().Add(d)
	if err := os.Chtimes(name, mt, mt); err != nil {
		t.Fatal(err)
	}
}

// A write that stopped after its sidecar and before the truncate leaves a
// healthy older file and a newer copy: the copy is used, and the next
// write keeps it (#2353).
func TestConn3xFilesystem_newerCopyBesideHealthyState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 1, "file")
	side := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, side, "L", 9, "sidecar")
	conn3xTouch(t, side, path, time.Second)
	warns := conn3xWarnings(t)
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	ls.SetBackupPath(path + ".backup")
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := conn3xMarker(t, ls.State()); got != "sidecar" {
		t.Fatalf("read %q, want sidecar", got)
	}
	if len(*warns) != 1 || !strings.Contains((*warns)[0], side) || !strings.Contains((*warns)[0], "interrupted write") {
		t.Fatalf("want one warning naming %s, got %q", side, *warns)
	}
	if err := ls.WriteState(ls.State()); err != nil {
		t.Fatal(err)
	}
	if err := ls.PersistState(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 0 {
		t.Fatalf("copy left after the write: %v", left)
	}
	ls = NewFilesystem(path, encryption.StateEncryptionDisabled())
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, serial := conn3xMarker(t, ls.State()), ls.StateSnapshotMeta().Serial; got != "sidecar" || serial != 9 {
		t.Fatalf("read %q serial %d, want sidecar serial 9", got, serial)
	}
}

// Beside a healthy state, a copy of another lineage, or of a serial not
// above the file's, is never used, and nothing is said about it.
func TestConn3xFilesystem_healthyStateIgnoresOtherCopies(t *testing.T) {
	for _, c := range []struct {
		lineage string
		serial  uint64
	}{{"other", 9}, {"L", 5}, {"L", 3}} {
		path := filepath.Join(t.TempDir(), "terraform.tfstate")
		conn3xWriteFile(t, path, "L", 5, "file")
		side := conn3xSidecarPath(t, path)
		conn3xWriteFile(t, side, c.lineage, c.serial, "sidecar")
		conn3xTouch(t, side, path, time.Second)
		warns := conn3xWarnings(t)
		if got := conn3xMarker(t, conn3xRead(t, path)); got != "file" {
			t.Fatalf("%s/%d: read %q, want file", c.lineage, c.serial, got)
		}
		if len(*warns) != 0 {
			t.Fatalf("%s/%d: unexpected warnings %q", c.lineage, c.serial, *warns)
		}
	}
}

// Of two newer copies, the higher serial is used: the later of two
// interrupted writes.
func TestConn3xFilesystem_newestOfTwoCopies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 1, "file")
	// Names in listing order, the highest serial in the middle, so neither
	// the first nor the last copy listed wins by position.
	n := byte(0)
	old := conn3xRandom
	conn3xRandom = func(b []byte) (int, error) {
		clear(b)
		n++
		b[len(b)-1] = n
		return len(b), nil
	}
	t.Cleanup(func() { conn3xRandom = old })
	for _, c := range []struct {
		serial uint64
		marker string
	}{{3, "three"}, {4, "four"}, {2, "two"}} {
		side := conn3xSidecarPath(t, path)
		conn3xWriteFile(t, side, "L", c.serial, c.marker)
		conn3xTouch(t, side, path, time.Second)
	}
	conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "four" {
		t.Fatalf("read %q, want four", got)
	}
}

// A copy with the file's own modification time can't be ordered: it is
// named, not used, and a write in the same command keeps it.
func TestConn3xFilesystem_sameTimeCopyKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 1, "file")
	side := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, side, "L", 9, "sidecar")
	conn3xTouch(t, side, path, 0)
	warns := conn3xWarnings(t)
	if err := conn3xPersist(t, path, "next"); err != nil {
		t.Fatal(err)
	}
	if len(*warns) != 1 || !strings.Contains((*warns)[0], side) || !strings.Contains((*warns)[0], "`conn3x state push "+side+"`") {
		t.Fatalf("want one warning naming %s with a plain push, got %q", side, *warns)
	}
	if left := conn3xSidecars(t, path); len(left) != 1 || left[0] != side {
		t.Fatalf("want the copy kept, got %v", left)
	}
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "next" {
		t.Fatalf("read %q, want next", got)
	}
}

func TestConn3xFilesystem_damagedFileRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, []byte(`{"version": 4, "lin`), 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 2, "sidecar")
	conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "sidecar" {
		t.Fatalf("read %q, want sidecar", got)
	}
}

func TestConn3xFilesystem_missingFileDoesNotRecover(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 2, "sidecar")
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "<nil>" {
		t.Fatalf("read %q, want no state", got)
	}
}

func TestConn3xFilesystem_lineageMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, path+".backup", "mine", 1, "backup")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "theirs", 5, "sidecar")
	warns := conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "<nil>" {
		t.Fatalf("read %q, want no state", got)
	}
	conn3xWarnedKept(t, *warns, "lineage")
	// state push refuses another lineage without -force (#2354).
	if !strings.Contains((*warns)[1], "`conn3x state push -force <file>`") || strings.Contains((*warns)[1], "`conn3x state push <file>`") {
		t.Fatalf("want -force advice for the other-lineage copy, got %q", (*warns)[1])
	}
}

func TestConn3xFilesystem_highestSerialWins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 7, "seven")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 3, "three")

	// With no lineage to check against, two copies are ambiguous.
	conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "<nil>" {
		t.Fatalf("read %q with no lineage reference, want no state", got)
	}

	conn3xWriteFile(t, path+".backup", "L", 1, "backup")
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "seven" {
		t.Fatalf("read %q, want seven", got)
	}
}

func TestConn3xFilesystem_symlinkSidecarRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "terraform.tfstate")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "elsewhere")
	conn3xWriteFile(t, target, "L", 2, "linked")
	if err := os.Symlink(target, conn3xSidecarPath(t, path)); err != nil {
		t.Fatal(err)
	}
	warns := conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "<nil>" {
		t.Fatalf("read %q through a link, want no state", got)
	}
	conn3xWarnedKept(t, *warns, "not a regular file")
}

// The write stays in place, so the lock on the state file holds across it.
func TestConn3xFilesystem_lockHeldAcrossWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 1, "one")
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	info := NewLockInfo()
	info.Operation = "test"
	id, err := ls.Lock(t.Context(), info)
	if err != nil {
		t.Fatal(err)
	}
	lockedElsewhere := func(when string) {
		out, err := exec.Command("go", "run", "testdata/lockstate.go", path).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %s %s", when, err, out)
		}
		if !strings.Contains(string(out), "lock failed") {
			t.Fatalf("%s: a second process locked the state: %s", when, out)
		}
	}
	lockedElsewhere("before the write")
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := ls.WriteState(conn3xState("two")); err != nil {
		t.Fatal(err)
	}
	if err := ls.PersistState(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	lockedElsewhere("after the write")
	if err := ls.Unlock(t.Context(), id); err != nil {
		t.Fatal(err)
	}
}

func conn3xLockAndRead(t *testing.T, path string) (*Filesystem, string, error) {
	t.Helper()
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	ls.SetBackupPath(path + ".backup")
	info := NewLockInfo()
	info.Operation = "test"
	id, err := ls.Lock(t.Context(), info)
	if err != nil {
		return nil, "", err
	}
	t.Cleanup(func() {
		if err := ls.Unlock(context.Background(), id); err != nil {
			t.Error(err)
		}
	})
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	return ls, id, nil
}

// Lock creates a missing state file before refreshState runs; that empty
// file is a new state, and must not adopt a sidecar.
func TestConn3xFilesystem_lockMissingFileDoesNotRecover(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 2, "sidecar")
	warns := conn3xWarnings(t)
	ls, _, err := conn3xLockAndRead(t, path)
	if err != nil {
		t.Fatal(err)
	}
	if got := conn3xMarker(t, ls.State()); got != "<nil>" {
		t.Fatalf("read %q into a new state, want no state", got)
	}
	if len(*warns) != 0 {
		t.Fatalf("unexpected warnings %q", *warns)
	}
}

func TestConn3xFilesystem_lockEmptyFileRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 2, "sidecar")
	warns := conn3xWarnings(t)
	ls, _, err := conn3xLockAndRead(t, path)
	if err != nil {
		t.Fatal(err)
	}
	if got := conn3xMarker(t, ls.State()); got != "sidecar" {
		t.Fatalf("read %q, want sidecar", got)
	}
	if len(*warns) != 1 {
		t.Fatalf("want one warning, got %q", *warns)
	}
}

// Lock parses the state file for the backup before refreshState runs; a
// damaged file with a trusted sidecar must not fail the lock, and must not
// become the backup.
func TestConn3xFilesystem_lockDamagedFileRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, []byte(`{"version": 4, "lin`), 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 2, "sidecar")
	warns := conn3xWarnings(t)
	ls, _, err := conn3xLockAndRead(t, path)
	if err != nil {
		t.Fatal(err)
	}
	if got := conn3xMarker(t, ls.State()); got != "sidecar" {
		t.Fatalf("read %q, want sidecar", got)
	}
	if len(*warns) != 1 {
		t.Fatalf("want one warning, got %q", *warns)
	}
	if err := ls.WriteState(conn3xState("next")); err != nil {
		t.Fatal(err)
	}
	if err := ls.PersistState(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".backup"); !os.IsNotExist(err) {
		t.Fatalf("the damaged file was backed up: %v", err)
	}
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "next" {
		t.Fatalf("read %q, want next", got)
	}
}

// Without a trusted sidecar a damaged file still fails the lock, as before.
func TestConn3xFilesystem_lockDamagedFileWrongLineage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, []byte(`{"version": 4, "lin`), 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, path+".backup", "mine", 1, "backup")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "theirs", 2, "sidecar")
	conn3xWarnings(t)
	if _, _, err := conn3xLockAndRead(t, path); err == nil {
		t.Fatal("lock succeeded on a damaged file with no trusted copy")
	}
}

// A sidecar name that already exists is refused, never overwritten.
func TestConn3xFilesystem_sidecarNameTaken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 1, "one")
	old := conn3xRandom
	conn3xRandom = func(b []byte) (int, error) {
		for i := range b {
			b[i] = 0
		}
		return len(b), nil
	}
	t.Cleanup(func() { conn3xRandom = old })
	taken := conn3xSidecarPath(t, path)
	if err := os.WriteFile(taken, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := conn3xPersist(t, path, "two"); err == nil {
		t.Fatal("write went ahead over an existing sidecar name")
	}
	if b, _ := os.ReadFile(taken); string(b) != "planted" {
		t.Fatalf("existing file at the sidecar name was overwritten: %q", b)
	}
	conn3xRandom = old
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "one" {
		t.Fatalf("read %q, want the state untouched", got)
	}
}

// conn3xWarnedKept checks for a refusal giving reason, then the warning
// naming the kept copies and how to restore one.
func conn3xWarnedKept(t *testing.T, warns []string, reason string) {
	t.Helper()
	if len(warns) != 2 || !strings.Contains(warns[0], reason) ||
		!strings.Contains(warns[1], "kept state copies") || !strings.Contains(warns[1], "conn3x state push") {
		t.Fatalf("want a refusal containing %q and a kept-copies warning, got %q", reason, warns)
	}
}

// A copy recovery refused stays through a write: it may be the only
// complete copy. The one recovered from goes.
func TestConn3xFilesystem_refusedCopySurvivesWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, path+".backup", "L", 1, "backup")
	used := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, used, "L", 2, "used")
	refused := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, refused, "other", 9, "refused")
	before, err := os.ReadFile(refused)
	if err != nil {
		t.Fatal(err)
	}

	warns := conn3xWarnings(t)
	if err := conn3xPersist(t, path, "next"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(*warns, "\n"), refused) {
		t.Fatalf("the kept copy %s isn't named in %q", refused, *warns)
	}
	if left := conn3xSidecars(t, path); len(left) != 1 || left[0] != refused {
		t.Fatalf("want only the refused copy left, got %v", left)
	}
	if after, _ := os.ReadFile(refused); string(after) != string(before) {
		t.Fatal("the refused copy changed")
	}
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "next" {
		t.Fatalf("read %q, want next", got)
	}
}

// A stale copy of the same lineage beside a healthy state is superseded
// by the next write, so emptying the state later can't bring it back.
// A copy of another lineage stays.
func TestConn3xFilesystem_staleCopyRemovedByWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 5, "current")
	stale := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, stale, "L", 3, "stale")
	other := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, other, "other", 9, "other")
	if err := conn3xPersist(t, path, "next"); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 1 || left[0] != other {
		t.Fatalf("want only the other-lineage copy left, got %v", left)
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, path+".backup", "L", 5, "backup")
	conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "<nil>" {
		t.Fatalf("emptied state came back as %q", got)
	}
}

// Serial isn't trusted to order copies after a forced push. A forced
// push that wrote the file and stopped before its sweep leaves an older,
// higher-serial copy beside it: that copy is older than the file, so it
// isn't used, and the next write removes it.
func TestConn3xFilesystem_higherSerialCopyRemovedByWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 1, "current")
	stale := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, stale, "L", 50, "stale")
	conn3xTouch(t, stale, path, -time.Second)
	own := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, own, "L", 1, "current") // the push's own copy
	warns := conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "current" {
		t.Fatalf("read %q, want current", got)
	}
	if len(*warns) != 1 || !strings.Contains((*warns)[0], stale) || !strings.Contains((*warns)[0], "older than") {
		t.Fatalf("want one warning naming %s as older, got %q", stale, *warns)
	}
	if err := conn3xPersist(t, path, "next"); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 0 {
		t.Fatalf("want the serial-50 copy removed, got %v", left)
	}
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := ls.StateSnapshotMeta().Serial; got != 2 {
		t.Fatalf("serial %d, want 2", got)
	}
}

// A forced push of a lower serial is a normal write: its sweep removes the
// newer copy it read, so no later read brings that copy back.
func TestConn3xFilesystem_forcedLowerPushWins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 5, "file")
	side := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, side, "L", 9, "interrupted")
	conn3xTouch(t, side, path, time.Second)
	conn3xWarnings(t)
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	ls.SetBackupPath(path + ".backup")
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := ls.WriteStateForMigration(statefile.New(conn3xState("pushed"), "L", 2), true); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 0 {
		t.Fatalf("copies left after the forced push: %v", left)
	}
	ls = NewFilesystem(path, encryption.StateEncryptionDisabled())
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, serial := conn3xMarker(t, ls.State()), ls.StateSnapshotMeta().Serial; got != "pushed" || serial >= 9 {
		t.Fatalf("read %q serial %d, want the pushed state below serial 9", got, serial)
	}
}

// The kept-copies warning says -force for a copy push would refuse: one
// of another lineage, or one whose serial doesn't follow the current
// state. With no current state to compare, plain push works (#2354).
func TestConn3xFilesystem_keptCopyPushAdvice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, path+".backup", "L", 1, "backup")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 5, "used")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 5, "used") // equal serial: push refuses it too
	lower := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, lower, "L", 3, "lower")
	other := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, other, "other", 9, "other")
	warns := conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "used" {
		t.Fatalf("read %q, want used", got)
	}
	kept := (*warns)[len(*warns)-1]
	_, force, ok := strings.Cut(kept, "`conn3x state push -force <file>` for ")
	if !ok || !strings.Contains(force, lower) || !strings.Contains(force, other) || strings.Contains(kept, "`conn3x state push <file>`") {
		t.Fatalf("want -force advice for %s and %s, got %q", lower, other, kept)
	}

	// No lineage to compare and two copies: nothing is used, and either
	// can be pushed plainly over the empty file.
	if err := os.Remove(path + ".backup"); err != nil {
		t.Fatal(err)
	}
	for _, n := range conn3xSidecars(t, path) {
		if n != lower && n != other {
			os.Remove(n)
		}
	}
	os.Remove(other)
	higher := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, higher, "L", 7, "higher")
	warns = conn3xWarnings(t)
	conn3xRead(t, path)
	kept = (*warns)[len(*warns)-1]
	if !strings.Contains(kept, "`conn3x state push <file>` for ") || strings.Contains(kept, "-force") {
		t.Fatalf("want plain push advice, got %q", kept)
	}
}

// Several reads in one command warn once.
func TestConn3xFilesystem_warnOncePerCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, path+".backup", "mine", 1, "backup")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "theirs", 5, "sidecar")
	warns := conn3xWarnings(t)
	for range 3 {
		conn3xRead(t, path)
	}
	conn3xWarnedKept(t, *warns, "lineage")
}
