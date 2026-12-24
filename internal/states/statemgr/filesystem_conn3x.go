// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package statemgr

// Crash-safe local state writes (#2346).
//
// Upstream writes terraform.tfstate by truncating it and writing the new
// snapshot into the same file, so an exit between the two leaves it empty.
// A rename over the file would be atomic, but the lock is held on the state
// file itself (fcntl on Unix, LockFileEx on Windows): a rename moves the
// path to a new, unlocked file, and on Windows it fails while any process
// has the file open. So the write stays in place, under the same lock, and
// a complete copy goes to a sidecar first:
//
//  1. marshal the snapshot once;
//  2. write it to .<state>.<random>.tmp (O_EXCL, O_NOFOLLOW, 0600), fsync
//     it and the directory;
//  3. truncate and write the state file, fsync it;
//  4. remove the sidecar, the one refreshState recovered from, and every
//     other trusted sidecar of the lineage just written.
//
// A sidecar of another lineage, or one that can't be trusted or read, is
// left alone: it may be the only complete copy.
//
// If the state file is later found empty or unparseable, refreshState
// recovers from the sidecar.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/opentofu/opentofu/internal/encryption"
	"github.com/opentofu/opentofu/internal/replacefile"
	"github.com/opentofu/opentofu/internal/states"
	"github.com/opentofu/opentofu/internal/states/statefile"
)

// conn3xWriteState writes b to the state file after truncating it. Tests
// replace it to fail between the truncate and the write.
var conn3xWriteState = func(f *os.File, b []byte) error {
	_, err := f.Write(b)
	return err
}

// conn3xWarned holds the warnings already given in this process.
var conn3xWarned sync.Map

// conn3xWarn tells the user about a recovery. Tests replace it.
var conn3xWarn = func(msg string) {
	log.Printf("[WARN] statemgr.Filesystem: %s", msg)
	fmt.Fprintf(os.Stderr, "Warning: %s\n", msg)
}

// conn3xRandom is the sidecar names' random source. Tests replace it.
var conn3xRandom = rand.Read

// conn3xSidecarName returns a new, unpredictable sidecar name for path.
func conn3xSidecarName(path string) (string, error) {
	var r [16]byte
	if _, err := conn3xRandom(r[:]); err != nil {
		return "", err
	}
	dir, base := filepath.Split(path)
	return filepath.Join(dir, "."+base+"."+hex.EncodeToString(r[:])+".tmp"), nil
}

// conn3xSidecarPattern matches the sidecars of path, and nothing else.
func conn3xSidecarPattern(path string) *regexp.Regexp {
	return regexp.MustCompile(`^\.` + regexp.QuoteMeta(filepath.Base(path)) + `\.[0-9a-f]{32}\.tmp$`)
}

// conn3xWriteSidecar writes b to a new sidecar of path and syncs it. The
// sidecar holds secrets: it is created 0600 with O_EXCL and O_NOFOLLOW, so
// it is never wider than that and never lands through a link.
func conn3xWriteSidecar(path string, b []byte) (string, error) {
	name, err := conn3xSidecarName(path)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|conn3xNoFollow, 0o600)
	if err != nil {
		return "", err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(name)
		return "", err
	}
	conn3xSyncDir(filepath.Dir(name))
	return name, nil
}

// conn3xRemoveRecovered removes the sidecar refreshState recovered from,
// now that a write has replaced it.
func (s *Filesystem) conn3xRemoveRecovered() {
	if s.conn3xRecovered == "" {
		return
	}
	conn3xRemove(s.conn3xRecovered)
	s.conn3xRecovered = ""
}

// conn3xRemoveSuperseded removes, after a durable write, every sidecar we
// trust with the lineage just written: the write is newer than all of
// them, whatever their serial (a forced push can lower it). A copy of
// another lineage, or one we can't trust or read, may be the only
// complete one left, so it stays until the user removes it.
func (s *Filesystem) conn3xRemoveSuperseded(lineage string) {
	stateFi, err := os.Stat(s.path)
	if err != nil {
		return
	}
	trust := func(fi os.FileInfo) error { return conn3xTrust(fi, stateFi) }
	for _, name := range conn3xSidecarNames(s.path) {
		if sf, err := conn3xReadNoFollow(name, s.encryption, trust); err == nil && sf.Lineage == lineage {
			conn3xRemove(name)
		}
	}
}

// conn3xSidecarNames lists the sidecars of path.
func conn3xSidecarNames(path string) []string {
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	re := conn3xSidecarPattern(path)
	var out []string
	for _, e := range entries {
		if re.MatchString(e.Name()) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

func conn3xRemove(name string) {
	// os.Remove removes a link itself, never its target.
	if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
		log.Printf("[WARN] statemgr.Filesystem: could not remove %s: %s", name, err)
	}
}

// conn3xPersist replaces upstream's truncate-then-write in persistState.
func (s *Filesystem) conn3xPersist(state *states.State) error {
	if state == nil {
		// if we have no state, don't write anything else.
		if err := s.conn3xTruncate(); err != nil {
			return err
		}
		log.Print("[TRACE] statemgr.Filesystem: state is nil, so leaving the file empty")
		s.conn3xRemoveRecovered()
		return nil
	}

	if s.readFile == nil || !statefile.StatesMarshalEqual(s.file.State, s.readFile.State) {
		s.file.Serial++
		log.Printf("[TRACE] statemgr.Filesystem: state has changed since last snapshot, so incrementing serial to %d", s.file.Serial)
	} else {
		log.Print("[TRACE] statemgr.Filesystem: no state changes since last snapshot")
	}

	var buf bytes.Buffer
	if err := statefile.WriteIndent(s.file, &buf, s.encryption); err != nil {
		return err
	}
	sidecar, err := conn3xWriteSidecar(s.path, buf.Bytes())
	if err != nil {
		return fmt.Errorf("failed to write a copy of the state before replacing %s: %w", s.path, err)
	}

	log.Printf("[TRACE] statemgr.Filesystem: writing snapshot at %s", s.path)
	if err := s.conn3xTruncate(); err != nil {
		os.Remove(sidecar) // the state file is untouched
		return err
	}
	err = conn3xWriteState(s.stateFileOut, buf.Bytes())
	if err == nil {
		err = s.stateFileOut.Sync()
	}
	if err != nil {
		// The state file may be empty or half written: keep the sidecar,
		// it is the only complete copy.
		return fmt.Errorf("failed to write state to %s (a complete copy is kept in %s): %w", s.path, sidecar, err)
	}
	conn3xRemove(sidecar)
	s.conn3xRemoveRecovered()
	s.conn3xRemoveSuperseded(s.file.Lineage)

	// Any future reads must come from the file we've now updated
	s.readPath = s.path
	return nil
}

func (s *Filesystem) conn3xTruncate() error {
	if _, err := s.stateFileOut.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return s.stateFileOut.Truncate(0)
}

// conn3xWriteBackup writes the backup snapshot through a sidecar and a
// rename, so it is 0600, never written through a link, and never left
// half written. Nothing locks the backup, so a rename is safe here.
func conn3xWriteBackup(path string, f *statefile.File, enc encryption.StateEncryption) error {
	var buf bytes.Buffer
	if err := statefile.WriteIndent(f, &buf, enc); err != nil {
		return err
	}
	tmp, err := conn3xWriteSidecar(path, buf.Bytes())
	if err != nil {
		return err
	}
	if err := replacefile.AtomicRename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	conn3xSyncDir(filepath.Dir(path))
	return nil
}

// conn3xRecover is called with the result of reading the state file in
// refreshState. If the file this manager writes existed before it and is
// empty or doesn't parse, it returns the snapshot from a sidecar left by an
// interrupted write, when one can be trusted. Otherwise it returns f and err
// unchanged.
func (s *Filesystem) conn3xRecover(f *statefile.File, err error) (*statefile.File, error) {
	if err == nil || s.readPath != s.path {
		return f, err
	}
	if rf, name := s.conn3xSidecar(true); rf != nil {
		s.conn3xRecovered = name
		return rf, nil
	}
	return f, err
}

// conn3xBackupRead is called with the result of reading the state file in
// prepareBackupFile, which Lock runs before refreshState. A file that
// doesn't parse but has a trusted sidecar is not an error there, and is
// not kept as the backup: refreshState recovers the sidecar.
func (s *Filesystem) conn3xBackupRead(f *statefile.File, err error) (*statefile.File, error) {
	if rf, _ := s.conn3xSidecar(false); err == nil || err == statefile.ErrNoState || rf == nil {
		return f, err
	}
	log.Printf("[TRACE] statemgr.Filesystem: %s doesn't parse, but a copy can be recovered; not backing it up", s.path)
	return nil, statefile.ErrNoState
}

// conn3xSidecar returns the trusted sidecar snapshot for the state file
// and its name, or nil. warn says whether to tell the user what it finds.
func (s *Filesystem) conn3xSidecar(warn bool) (*statefile.File, string) {
	say := func(msg string) {
		if warn {
			// Once per command: several state managers may read the
			// same file.
			if _, dup := conn3xWarned.LoadOrStore(msg, true); !dup {
				conn3xWarn(msg)
			}
		} else {
			log.Printf("[TRACE] statemgr.Filesystem: %s", msg)
		}
	}
	// A file this manager created, or one that is missing, is a new state,
	// not a broken one: never fill it from a sidecar.
	if s.created {
		return nil, ""
	}
	stateFi, statErr := os.Stat(s.path)
	if statErr != nil {
		return nil, ""
	}
	trust := func(fi os.FileInfo) error { return conn3xTrust(fi, stateFi) }

	all := conn3xSidecarNames(s.path)
	if len(all) == 0 {
		return nil, ""
	}
	// Every copy not used is kept until a write supersedes it; say where,
	// and how to use one.
	keep := func(used string) {
		var kept []string
		for _, n := range all {
			if n != used {
				kept = append(kept, n)
			}
		}
		if len(kept) > 0 {
			say(fmt.Sprintf("kept state copies, which stay until you remove them or a write of their lineage replaces them: %s. To restore one by hand, inspect it, then run `conn3x state push <file>` or copy it over %s.", strings.Join(kept, ", "), s.path))
		}
	}

	// The lineage to trust: the last snapshot this manager knew, else the
	// backup on disk.
	var ref *statefile.File
	switch {
	case s.file != nil:
		ref = s.file
	case s.readFile != nil:
		ref = s.readFile
	case s.backupPath != "":
		var err error
		ref, err = conn3xReadNoFollow(s.backupPath, s.encryption, trust)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			// Fail closed: a backup that exists but can't be trusted is no
			// reason to take a sidecar on trust instead.
			say(fmt.Sprintf("not recovering %s from a copy: its backup %s can't be used to check the copy's lineage: %s", s.path, s.backupPath, err))
			keep("")
			return nil, ""
		}
	}

	var found []*statefile.File
	var names []string
	for _, name := range all {
		sf, readErr := conn3xReadNoFollow(name, s.encryption, trust)
		if readErr != nil {
			say(fmt.Sprintf("ignoring state copy %s: %s", name, readErr))
			continue
		}
		if ref != nil && sf.Lineage != ref.Lineage {
			say(fmt.Sprintf("ignoring state copy %s: its lineage %q is not this state's %q", name, sf.Lineage, ref.Lineage))
			continue
		}
		found = append(found, sf)
		names = append(names, name)
	}
	if len(found) == 0 || (ref == nil && len(found) != 1) {
		if len(found) > 1 {
			say(fmt.Sprintf("%s is empty or damaged and %d copies of it exist with nothing to choose between them", s.path, len(found)))
		}
		keep("")
		return nil, ""
	}
	best := 0
	for i := range found {
		if found[i].Serial > found[best].Serial {
			best = i
		}
	}
	say(fmt.Sprintf("%s is empty or damaged, probably from an interrupted write; using the copy in %s (serial %d). The next state write replaces the file and removes that copy.", s.path, names[best], found[best].Serial))
	keep(names[best])
	return found[best], names[best]
}

// conn3xReadNoFollow reads a state file, refusing anything but a regular
// file at path, and anything trust refuses.
func conn3xReadNoFollow(path string, enc encryption.StateEncryption, trust func(os.FileInfo) error) (*statefile.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	fh, err := os.OpenFile(path, os.O_RDONLY|conn3xNoFollow, 0)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	fi2, err := fh.Stat()
	if err != nil || !os.SameFile(fi, fi2) {
		return nil, errors.New("file changed while opening it")
	}
	if err := trust(fi2); err != nil {
		return nil, err
	}
	return statefile.Read(fh, enc)
}
