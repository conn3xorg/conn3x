// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package statemgr

import (
	"context"
	"errors"
	"fmt"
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

func conn3xReadErr(t *testing.T, path string) error {
	t.Helper()
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	ls.SetBackupPath(path + ".backup")
	return ls.RefreshState(t.Context())
}

// conn3xLocked returns a manager for path holding the lock, as plan and
// apply hold it before they read.
func conn3xLocked(t *testing.T, path string) *Filesystem {
	t.Helper()
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	ls.SetBackupPath(path + ".backup")
	info := NewLockInfo()
	info.Operation = "test"
	id, err := ls.Lock(t.Context(), info)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ls.Unlock(context.Background(), id); err != nil {
			t.Error(err)
		}
	})
	return ls
}

func conn3xLockedReadErr(t *testing.T, path string) error {
	t.Helper()
	return conn3xLocked(t, path).RefreshState(t.Context())
}

// An intact state file beside a trusted copy of its lineage with a higher
// serial is either an interrupted write or a rollback, and nothing on disk
// tells which: every read fails, naming both, and neither file changes,
// whatever the modification times say (#2353). A cp -p rollback leaves
// the copy newer; a touched or extracted stale copy can be either.
func TestConn3xFilesystem_newerCopyStopsReads(t *testing.T) {
	for _, d := range []time.Duration{time.Hour, 0, -time.Hour} {
		path := filepath.Join(t.TempDir(), "terraform.tfstate")
		conn3xWriteFile(t, path, "L", 4, "file")
		side := conn3xSidecarPath(t, path)
		conn3xWriteFile(t, side, "L", 9, "sidecar")
		conn3xTouch(t, side, path, d)
		before, _ := os.ReadFile(side)
		stateBefore, _ := os.ReadFile(path)
		// A read without the lock can't tell this from a write in
		// progress, so it reads the file as is.
		if got := conn3xMarker(t, conn3xRead(t, path)); got != "file" {
			t.Fatalf("mtime %v: unlocked read %q, want file", d, got)
		}
		err := conn3xLockedReadErr(t, path)
		if err == nil {
			t.Fatalf("mtime %v: locked read succeeded beside a newer copy", d)
		}
		for _, want := range []string{side, "serial 4", side + " (serial 9)", "cp " + side + " " + path, "rm " + side} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("mtime %v: error lacks %q: %s", d, want, err)
			}
		}
		// A locked write path stops too, and leaves both files alone.
		ls := conn3xLocked(t, path)
		if err := ls.WriteStateForMigration(statefile.New(conn3xState("pushed"), "L", 20), false); err == nil {
			t.Fatalf("mtime %v: a write went ahead beside a newer copy", d)
		}
		if after, _ := os.ReadFile(side); string(after) != string(before) {
			t.Fatalf("mtime %v: the copy changed", d)
		}
		if after, _ := os.ReadFile(path); string(after) != string(stateBefore) {
			t.Fatalf("mtime %v: the state file changed", d)
		}
	}
}

// The commands in the error use absolute paths, so they work from the
// shell's own directory when Conn3x ran with -chdir.
func TestConn3xFilesystem_newerCopyAbsolutePaths(t *testing.T) {
	dir := t.TempDir()
	conn3xWriteFile(t, filepath.Join(dir, "terraform.tfstate"), "L", 4, "file")
	side := conn3xSidecarPath(t, filepath.Join(dir, "terraform.tfstate"))
	conn3xWriteFile(t, side, "L", 9, "sidecar")
	t.Chdir(dir)
	err := conn3xLockedReadErr(t, "terraform.tfstate")
	if err == nil {
		t.Fatal("locked read succeeded beside a newer copy")
	}
	abs, _ := filepath.Abs("terraform.tfstate")
	sideAbs, _ := filepath.Abs(filepath.Base(side))
	for _, want := range []string{"cp " + conn3xQuote(sideAbs) + " " + conn3xQuote(abs), "rm " + conn3xQuote(sideAbs)} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error lacks %q: %s", want, err)
		}
	}
}

// Reads without the lock, as output, show and state list make, run while
// a locked writer writes; each write's sidecar briefly has the next serial
// beside the current file, and no such read may stop on it.
func TestConn3xFilesystem_unlockedReadsDuringWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 1, "w0")
	w := conn3xLocked(t, path)
	if err := w.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	errs := make(chan error, 1)
	go func() {
		defer close(errs)
		for {
			select {
			case <-done:
				return
			default:
			}
			ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
			if err := ls.RefreshState(context.Background()); err != nil {
				errs <- err
				return
			}
		}
	}()
	for i := range 200 {
		if err := w.WriteState(conn3xState(fmt.Sprintf("w%d", i+1))); err != nil {
			t.Fatal(err)
		}
		if err := w.PersistState(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
	}
	close(done)
	if err := <-errs; err != nil {
		t.Fatalf("an unlocked read failed during writes: %s", err)
	}
	// A true leftover still stops the read of the manager holding the lock.
	conn3xWriteFile(t, conn3xSidecarPath(t, path), w.StateSnapshotMeta().Lineage, w.StateSnapshotMeta().Serial+1, "leftover")
	if err := w.RefreshState(t.Context()); err == nil || !strings.Contains(err.Error(), "higher serial") {
		t.Fatalf("want the locked read to stop on the leftover copy, got %v", err)
	}
}

// The two commands the error gives both settle it.
func TestConn3xFilesystem_newerCopyResolved(t *testing.T) {
	setup := func() (string, string) {
		path := filepath.Join(t.TempDir(), "terraform.tfstate")
		conn3xWriteFile(t, path, "L", 4, "file")
		side := conn3xSidecarPath(t, path)
		conn3xWriteFile(t, side, "L", 9, "sidecar")
		return path, side
	}

	// cp <copy> <state>: the copy is the state, and the next write
	// removes the copy, whose serial it now matches.
	path, side := setup()
	b, err := os.ReadFile(side)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "sidecar" {
		t.Fatalf("after cp, read %q, want sidecar", got)
	}
	if err := conn3xPersist(t, path, "next"); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 0 {
		t.Fatalf("after cp and a write, copies left: %v", left)
	}

	// rm <copy>: the current state stands.
	path, side = setup()
	if err := os.Remove(side); err != nil {
		t.Fatal(err)
	}
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "file" {
		t.Fatalf("after rm, read %q, want file", got)
	}
}

// Lock parses the state for the backup before refreshState; an intact
// file locks, and the read that follows stops.
func TestConn3xFilesystem_newerCopyStopsLockedRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 4, "file")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 9, "sidecar")
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	ls.SetBackupPath(path + ".backup")
	info := NewLockInfo()
	info.Operation = "test"
	id, err := ls.Lock(t.Context(), info)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ls.Unlock(context.Background(), id); err != nil {
			t.Error(err)
		}
	})
	if err := ls.RefreshState(t.Context()); err == nil {
		t.Fatal("locked read succeeded beside a newer copy")
	}
}

// Beside a healthy state, a copy of another lineage, or of a serial not
// above the file's, never stops a read, and nothing is said about it.
func TestConn3xFilesystem_healthyStateIgnoresOtherCopies(t *testing.T) {
	for _, c := range []struct {
		lineage string
		serial  uint64
	}{{"other", 9}, {"L", 5}, {"L", 3}} {
		path := filepath.Join(t.TempDir(), "terraform.tfstate")
		conn3xWriteFile(t, path, "L", 5, "file")
		conn3xWriteFile(t, conn3xSidecarPath(t, path), c.lineage, c.serial, "sidecar")
		warns := conn3xWarnings(t)
		ls := conn3xLocked(t, path)
		if err := ls.RefreshState(t.Context()); err != nil {
			t.Fatalf("%s/%d: locked read failed: %s", c.lineage, c.serial, err)
		}
		if got := conn3xMarker(t, ls.State()); got != "file" {
			t.Fatalf("%s/%d: read %q, want file", c.lineage, c.serial, got)
		}
		if len(*warns) != 0 {
			t.Fatalf("%s/%d: unexpected warnings %q", c.lineage, c.serial, *warns)
		}
	}
}

// The error names every higher copy, offers cp for the highest, and rm
// for them all.
func TestConn3xFilesystem_newerCopiesNamesHighest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 1, "file")
	var names []string
	for _, serial := range []uint64{3, 7, 5} {
		n := conn3xSidecarPath(t, path)
		conn3xWriteFile(t, n, "L", serial, "copy")
		names = append(names, n)
	}
	err := conn3xLockedReadErr(t, path)
	if err == nil {
		t.Fatal("read succeeded beside newer copies")
	}
	msg := err.Error()
	if !strings.Contains(msg, "cp "+names[1]+" ") || !strings.Contains(msg, names[1]+" (serial 7)") {
		t.Fatalf("want cp of the serial-7 copy %s, got %s", names[1], msg)
	}
	_, rm, _ := strings.Cut(msg, "  rm ")
	for _, n := range names {
		if !strings.Contains(rm, n) {
			t.Fatalf("want %s in the rm command, got %s", n, msg)
		}
	}
}

func TestConn3xFilesystem_shellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/a/b.tmp":       "/a/b.tmp",
		"/My Docs/b.tmp": "'/My Docs/b.tmp'",
		"/it's/b":        `'/it'\''s/b'`,
	} {
		if got := conn3xQuote(in); got != want {
			t.Errorf("conn3xQuote(%q) = %s, want %s", in, got, want)
		}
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
		!strings.Contains(warns[1], "kept state copies") || !strings.Contains(warns[1], "inspect it") {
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
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 5, "equal") // equal serial: superseded too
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

// A normal write never removes a trusted copy of its lineage with a
// higher serial: it may be a newer write that never landed. The next
// read stops on it instead (#2353).
func TestConn3xFilesystem_writeKeepsHigherCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 1, "current")
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	ls.SetBackupPath(path + ".backup")
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	high := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, high, "L", 50, "high")
	if err := ls.WriteState(conn3xState("next")); err != nil {
		t.Fatal(err)
	}
	if err := ls.PersistState(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 1 || left[0] != high {
		t.Fatalf("want the serial-50 copy kept, got %v", left)
	}
	if err := conn3xLockedReadErr(t, path); err == nil || !strings.Contains(err.Error(), high) {
		t.Fatalf("want the next read to stop on %s, got %v", high, err)
	}
}

// A forced push replaces the state on the user's word, so it removes every
// trusted copy of the lineage it wrote, higher serials included, and no
// later read stops on one. Copies of other lineages stay.
func TestConn3xFilesystem_forcedPushSweeps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "A", 5, "file")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "B", 9, "kept") // ignored by the read: another lineage
	other := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, other, "C", 9, "other")
	conn3xWarnings(t)
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	ls.SetBackupPath(path + ".backup")
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := ls.WriteStateForMigration(statefile.New(conn3xState("pushed"), "B", 2), true); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 1 || left[0] != other {
		t.Fatalf("want only the other-lineage copy left after the forced push, got %v", left)
	}
	ls = NewFilesystem(path, encryption.StateEncryptionDisabled())
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, serial := conn3xMarker(t, ls.State()), ls.StateSnapshotMeta().Serial; got != "pushed" || serial >= 9 {
		t.Fatalf("read %q serial %d, want the pushed state below serial 9", got, serial)
	}
}

// A push that isn't forced is a normal write: a higher copy of the
// lineage it wrote stays.
func TestConn3xFilesystem_unforcedImportKeepsHigherCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	high := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, high, "B", 9, "kept")
	if err := ls.WriteStateForMigration(statefile.New(conn3xState("pushed"), "B", 2), false); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 1 || left[0] != high {
		t.Fatalf("want the serial-9 copy kept, got %v", left)
	}
}

// The kept-copies warning gives advice that can be followed (#2354): -force
// for a copy push would refuse (another lineage, or a serial not above the
// current state's); plain push when it would take it.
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
	_, advice, _ := strings.Cut(kept, "To restore ")
	if !strings.Contains(advice, lower) || !strings.Contains(advice, other) ||
		!strings.Contains(kept, "`conn3x state push -force <file>`") || strings.Contains(kept, "`conn3x state push <file>`") {
		t.Fatalf("want -force advice for %s and %s, got %q", lower, other, kept)
	}

	// No lineage to compare and two copies: nothing is used, and either
	// can be pushed plainly over the empty file.
	path = filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 7, "seven")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 3, "three")
	warns = conn3xWarnings(t)
	conn3xRead(t, path)
	kept = (*warns)[len(*warns)-1]
	if !strings.Contains(kept, "`conn3x state push <file>`") || strings.Contains(kept, "-force") {
		t.Fatalf("want plain push advice, got %q", kept)
	}
}

// A damaged file fails state push's own read, so with nothing recovered
// the advice is to copy a kept copy over it, not to push it (#2354).
func TestConn3xFilesystem_keptCopyDamagedAdvice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, []byte(`{"version": 4, "lin`), 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, path+".backup", "mine", 1, "backup")
	side := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, side, "theirs", 5, "sidecar")
	warns := conn3xWarnings(t)
	if err := conn3xReadErr(t, path); err == nil {
		t.Fatal("a damaged file with no usable copy read without error")
	}
	kept := (*warns)[len(*warns)-1]
	if !strings.Contains(kept, side) || !strings.Contains(kept, "copy it over "+path) || strings.Contains(kept, "conn3x state push") {
		t.Fatalf("want copy-over advice and no push advice, got %q", kept)
	}
}

// A copy that can't be read gets no push advice: it can only be inspected
// or deleted (#2354).
func TestConn3xFilesystem_keptCopyUnreadableAdvice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, path+".backup", "L", 1, "backup")
	bad := conn3xSidecarPath(t, path)
	if err := os.WriteFile(bad, []byte("not a state"), 0o600); err != nil {
		t.Fatal(err)
	}
	warns := conn3xWarnings(t)
	conn3xRead(t, path)
	kept := (*warns)[len(*warns)-1]
	if !strings.Contains(kept, bad+" can't be read or trusted: inspect it, or delete it") || strings.Contains(kept, "conn3x state push") || strings.Contains(kept, "copy it over") {
		t.Fatalf("want inspect-or-delete advice only, got %q", kept)
	}
}

// A locked write that doesn't change the serial supersedes a copy of that
// same serial: a write that stopped after the state file landed and
// before its sweep leaves exactly that.
func TestConn3xFilesystem_equalSerialCopySwept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 5, "same")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 5, "same")
	ls := conn3xLocked(t, path)
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := ls.WriteState(conn3xState("same")); err != nil {
		t.Fatal(err)
	}
	if err := ls.PersistState(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 0 {
		t.Fatalf("want the equal-serial copy removed, got %v", left)
	}
}

// A write without the lock can't tell an equal-serial copy from another
// run's write of different content, so it keeps it and names it, by its
// absolute path, with the rm line (#2359). Lower serials still go.
func TestConn3xFilesystem_unlockedWriteKeepsEqualCopy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 5, "current")
	lower := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, lower, "L", 5, "lower") // below the serial written
	equal := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, equal, "L", 6, "theirs")
	before, _ := os.ReadFile(equal)
	warns := conn3xWarnings(t)
	t.Chdir(dir)
	if err := conn3xPersist(t, "terraform.tfstate", "mine"); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 1 || left[0] != equal {
		t.Fatalf("want only the equal-serial copy kept, got %v", left)
	}
	if after, _ := os.ReadFile(equal); string(after) != string(before) {
		t.Fatal("the kept copy changed")
	}
	abs, _ := filepath.Abs(filepath.Base(equal))
	// The read hints first (the copy is above serial 5); then the write
	// warns once about the copy it kept.
	if len(*warns) != 2 || !strings.Contains((*warns)[1], "kept state copy "+abs) || !strings.Contains((*warns)[1], "rm "+conn3xQuote(abs)) {
		t.Fatalf("want a hint, then one warning naming %s with its rm line, got %q", abs, *warns)
	}
	// A forced push without the lock still takes it, and says nothing.
	*warns = nil
	conn3xWarned.Clear()
	ls := NewFilesystem("terraform.tfstate", encryption.StateEncryptionDisabled())
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := ls.WriteStateForMigration(statefile.New(conn3xState("pushed"), "L", 6), true); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 0 || len(*warns) != 0 {
		t.Fatalf("want the forced push to remove the copy silently, got %v %q", left, *warns)
	}
	// The same manager's next, normal write is no longer forced.
	high := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, high, "L", 50, "high")
	if err := ls.WriteState(conn3xState("after")); err != nil {
		t.Fatal(err)
	}
	if err := ls.PersistState(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if left := conn3xSidecars(t, path); len(left) != 1 || left[0] != high {
		t.Fatalf("want the serial-50 copy kept by a normal write, got %v", left)
	}
}

// A read without the lock, beside a higher copy, reads the file, succeeds,
// and hints once per command on stderr (#2359).
func TestConn3xFilesystem_unlockedReadHints(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 4, "file")
	side := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, side, "L", 9, "sidecar")
	warns := conn3xWarnings(t)
	for range 3 {
		if got := conn3xMarker(t, conn3xRead(t, path)); got != "file" {
			t.Fatalf("unlocked read %q, want file", got)
		}
	}
	if len(*warns) != 1 {
		t.Fatalf("want one hint, got %q", *warns)
	}
	for _, want := range []string{side + " (serial 9)", "run in progress", "leftover", "will stop on the copy"} {
		if !strings.Contains((*warns)[0], want) {
			t.Fatalf("hint lacks %q: %s", want, (*warns)[0])
		}
	}
	// Nothing to hint about: lower, equal, other-lineage copies.
	path = filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 4, "file")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 4, "equal")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "other", 9, "other")
	warns = conn3xWarnings(t)
	conn3xRead(t, path)
	if len(*warns) != 0 {
		t.Fatalf("want no hint, got %q", *warns)
	}
}

// The kept-copies list and the copy-over target are absolute, so they
// work from the shell's own directory after -chdir (#2359).
func TestConn3xFilesystem_keptCopyAbsolutePaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "terraform.tfstate")
	if err := os.WriteFile(path, []byte(`{"version": 4, "lin`), 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, path+".backup", "mine", 1, "backup")
	side := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, side, "theirs", 5, "sidecar")
	warns := conn3xWarnings(t)
	t.Chdir(dir)
	ls := NewFilesystem("terraform.tfstate", encryption.StateEncryptionDisabled())
	ls.SetBackupPath("terraform.tfstate.backup")
	if err := ls.RefreshState(t.Context()); err == nil {
		t.Fatal("a damaged file with no usable copy read without error")
	}
	abs, _ := filepath.Abs("terraform.tfstate")
	sideAbs, _ := filepath.Abs(filepath.Base(side))
	kept := (*warns)[len(*warns)-1]
	for _, want := range []string{"supersedes them: " + sideAbs + ".", "To restore " + sideAbs + ",", "copy it over " + abs + " "} {
		if !strings.Contains(kept, want) {
			t.Fatalf("advice lacks %q: %s", want, kept)
		}
	}
}

// conn3xSplitLocked returns a manager reading a and writing b, holding the
// lock on b, as -state=a -state-out=b does.
func conn3xSplitLocked(t *testing.T, a, b string) *Filesystem {
	t.Helper()
	ls := NewFilesystemBetweenPaths(a, b, encryption.StateEncryptionDisabled())
	ls.SetBackupPath(b + ".backup")
	info := NewLockInfo()
	info.Operation = "test"
	id, err := ls.Lock(t.Context(), info)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ls.Unlock(context.Background(), id); err != nil {
			t.Error(err)
		}
	})
	return ls
}

// With -state=A -state-out=B, a damaged A recovers from its own sidecar,
// with or without the lock. The write goes to B, and A and its copy stay
// as they are, since this manager never writes A (#2357).
func TestConn3xFilesystem_splitDamagedReadRecovers(t *testing.T) {
	for _, locked := range []bool{false, true} {
		dir := t.TempDir()
		a, b := filepath.Join(dir, "a.tfstate"), filepath.Join(dir, "b.tfstate")
		if err := os.WriteFile(a, []byte(`{"version": 4, "lin`), 0o600); err != nil {
			t.Fatal(err)
		}
		side := conn3xSidecarPath(t, a)
		conn3xWriteFile(t, side, "L", 3, "copy")
		aBefore, _ := os.ReadFile(a)
		warns := conn3xWarnings(t)
		var ls *Filesystem
		if locked {
			ls = conn3xSplitLocked(t, a, b)
		} else {
			ls = NewFilesystemBetweenPaths(a, b, encryption.StateEncryptionDisabled())
		}
		if err := ls.RefreshState(t.Context()); err != nil {
			t.Fatalf("locked %v: %s", locked, err)
		}
		if got := conn3xMarker(t, ls.State()); got != "copy" {
			t.Fatalf("locked %v: read %q, want copy", locked, got)
		}
		if len(*warns) == 0 || !strings.Contains((*warns)[0], side) || !strings.Contains((*warns)[0], "Writes go to "+b) {
			t.Fatalf("locked %v: want a recovery warning naming %s and %s, got %q", locked, side, b, *warns)
		}
		if err := ls.WriteState(conn3xState("next")); err != nil {
			t.Fatal(err)
		}
		if err := ls.PersistState(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
		if got := conn3xMarker(t, conn3xRead(t, b)); got != "next" {
			t.Fatalf("locked %v: B holds %q, want next", locked, got)
		}
		if after, _ := os.ReadFile(a); string(after) != string(aBefore) {
			t.Fatalf("locked %v: A changed", locked)
		}
		if left := conn3xSidecars(t, a); len(left) != 1 || left[0] != side {
			t.Fatalf("locked %v: want A's copy kept, got %v", locked, left)
		}
	}
}

// With -state=A -state-out=B, an intact A beside a higher copy of its
// lineage stops a locked read, though the lock is on B: reading the older
// A and writing it to B is what the stop exists to prevent. Without the
// lock the read returns A and hints. Neither file changes (#2357).
func TestConn3xFilesystem_splitNewerCopyStops(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.tfstate"), filepath.Join(dir, "b.tfstate")
	conn3xWriteFile(t, a, "L", 4, "file")
	side := conn3xSidecarPath(t, a)
	conn3xWriteFile(t, side, "L", 9, "sidecar")
	sideBefore, _ := os.ReadFile(side)
	warns := conn3xWarnings(t)
	ls := NewFilesystemBetweenPaths(a, b, encryption.StateEncryptionDisabled())
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatalf("unlocked split read failed: %s", err)
	}
	if got := conn3xMarker(t, ls.State()); got != "file" {
		t.Fatalf("unlocked split read %q, want file", got)
	}
	if len(*warns) != 1 || !strings.Contains((*warns)[0], side) {
		t.Fatalf("want one hint naming %s, got %q", side, *warns)
	}
	err := conn3xSplitLocked(t, a, b).RefreshState(t.Context())
	if err == nil {
		t.Fatal("locked split read succeeded beside a newer copy of A")
	}
	for _, want := range []string{a + " has serial 4", side + " (serial 9)", "cp " + side + " " + a, "rm " + side} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error lacks %q: %s", want, err)
		}
	}
	if after, _ := os.ReadFile(side); string(after) != string(sideBefore) {
		t.Fatal("A's copy changed")
	}
	if _, err := os.Stat(b); err == nil {
		if got := conn3xMarker(t, conn3xRead(t, b)); got != "<nil>" {
			t.Fatalf("B was written: %q", got)
		}
	}
}

// Under the lock, a split pair also checks B, which its first write
// replaces: an intact B beside a higher copy of B's lineage stops the run
// before B is overwritten (#2357).
func TestConn3xFilesystem_splitNewerCopyBesideOutputStops(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.tfstate"), filepath.Join(dir, "b.tfstate")
	conn3xWriteFile(t, a, "LA", 4, "a")
	conn3xWriteFile(t, b, "LB", 2, "b")
	side := conn3xSidecarPath(t, b)
	conn3xWriteFile(t, side, "LB", 7, "b-copy")
	err := conn3xSplitLocked(t, a, b).RefreshState(t.Context())
	if err == nil || !strings.Contains(err.Error(), b+" has serial 2") || !strings.Contains(err.Error(), side+" (serial 7)") {
		t.Fatalf("want the locked split read to stop on %s, got %v", side, err)
	}
	// Without the lock nothing reads B, so nothing stops, even for a
	// manager that held the lock and let it go.
	ls := NewFilesystemBetweenPaths(a, b, encryption.StateEncryptionDisabled())
	info := NewLockInfo()
	info.Operation = "test"
	id, err := ls.Lock(t.Context(), info)
	if err != nil {
		t.Fatal(err)
	}
	if err := ls.Unlock(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// A forced push whose write fails sweeps nothing: its own copy may be the
// only complete state left.
func TestConn3xFilesystem_failedForcedPushSweepsNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "A", 5, "file")
	ls := NewFilesystem(path, encryption.StateEncryptionDisabled())
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	old := conn3xWriteState
	conn3xWriteState = func(*os.File, []byte) error { return errors.New("killed") }
	t.Cleanup(func() { conn3xWriteState = old })
	if err := ls.WriteStateForMigration(statefile.New(conn3xState("pushed"), "B", 2), true); err == nil {
		t.Fatal("want the injected error")
	}
	if left := conn3xSidecars(t, path); len(left) != 1 {
		t.Fatalf("want the push's own copy kept, got %v", left)
	}
}

// When a copy was recovered from a damaged file, state push can read the
// state again, so the advice for the other copies is push, not copy over.
func TestConn3xFilesystem_keptCopyAdviceAfterRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	if err := os.WriteFile(path, []byte(`{"version": 4, "lin`), 0o600); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, path+".backup", "L", 1, "backup")
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", 5, "used")
	lower := conn3xSidecarPath(t, path)
	conn3xWriteFile(t, lower, "L", 3, "lower")
	warns := conn3xWarnings(t)
	if got := conn3xMarker(t, conn3xRead(t, path)); got != "used" {
		t.Fatalf("read %q, want used", got)
	}
	kept := (*warns)[len(*warns)-1]
	if !strings.Contains(kept, lower) || !strings.Contains(kept, "`conn3x state push -force <file>`") || strings.Contains(kept, "copy it over") {
		t.Fatalf("want -force push advice for %s, got %q", lower, kept)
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

// The split pair's check of the output file never runs for a single path:
// after a locked write, the snapshot Lock read is stale, and a copy at the
// serial just written is no newer than the file (#2357).
func TestConn3xFilesystem_lockedRereadAfterWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "terraform.tfstate")
	conn3xWriteFile(t, path, "L", 1, "one")
	ls := conn3xLocked(t, path)
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := ls.WriteState(conn3xState("two")); err != nil {
		t.Fatal(err)
	}
	if err := ls.PersistState(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	conn3xWriteFile(t, conn3xSidecarPath(t, path), "L", ls.StateSnapshotMeta().Serial, "equal")
	if err := ls.RefreshState(t.Context()); err != nil {
		t.Fatalf("a copy at the serial just written stopped the reread: %s", err)
	}
}
