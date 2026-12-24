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
//     other trusted sidecar of the lineage just written whose serial is no
//     higher (a forced push removes them all; a write without the lock
//     keeps an equal serial, which may be another run's write, #2359).
//
// A sidecar of another lineage, one with a higher serial, or one that
// can't be trusted or read, is left alone: it may be the only complete
// copy.
//
// If the state file is later found empty or unparseable, refreshState
// recovers from the sidecar. If it parses but a trusted sidecar of its
// lineage has a higher serial, refreshState fails and names both, and the
// user keeps one (#2353): see conn3xNewerCopies. Without the lock it
// reads the file and prints a hint instead (#2359).
//
// With -state=A -state-out=B the first read is of A, and the lock is held
// on B (#2357). Recovery and the newer-copy check run on A's own sidecars.
// The lock on B doesn't exclude a writer of A, so a higher copy beside A
// may be one in progress; the check stops on it anyway, since reading the
// older A and writing it to B is what it exists to prevent. Under the lock
// it also checks B against the snapshot Lock read from it, so a leftover
// beside B stops the run before B is overwritten. A copy recovered beside
// A is kept: writes go to B, and A stays as it is.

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

// conn3xRemoveSuperseded removes, after a durable write of lineage and
// serial, every sidecar we trust with that lineage and a serial no higher.
// A higher-serial copy may be a newer write that never landed, so it
// stays, and the next read stops on it (#2353), unless this write is a
// forced push, which the user asked to replace everything. Without the
// lock, an equal serial may be another run's write of different content,
// so it stays too, and the user is told (#2359). A copy of another
// lineage, or one we can't trust or read, may be the only complete one
// left, so it stays until the user removes it.
func (s *Filesystem) conn3xRemoveSuperseded(lineage string, serial uint64, forced bool) {
	stateFi, err := os.Stat(s.path)
	if err != nil {
		return
	}
	trust := func(fi os.FileInfo) error { return conn3xTrust(fi, stateFi) }
	var kept, rm []string
	for _, name := range conn3xSidecarNames(s.path) {
		sf, err := conn3xReadNoFollow(name, s.encryption, trust)
		if err != nil || sf.Lineage != lineage {
			continue
		}
		switch {
		case forced || sf.Serial < serial || (sf.Serial == serial && s.lockID != ""):
			conn3xRemove(name)
		case sf.Serial == serial:
			abs := conn3xAbs(name) // usable from any directory (-chdir)
			kept = append(kept, abs)
			rm = append(rm, conn3xQuote(abs))
		}
	}
	if len(kept) > 0 {
		conn3xWarnOnce(fmt.Sprintf("kept state copy %s, which has the serial this write gave %s (%d): the write didn't hold the state lock, so it can't tell a leftover from another run's write. Once no other run uses this state, inspect it, then remove it:\n\n  rm %s\n\nor let the next locked write replace it.",
			strings.Join(kept, ", "), conn3xAbs(s.path), serial, strings.Join(rm, " ")))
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
	s.conn3xRemoveSuperseded(s.file.Lineage, s.file.Serial, s.conn3xForce)

	// Any future reads must come from the file we've now updated
	s.readPath = s.path
	return nil
}

// conn3xForcedPersist writes an import (state push). With force the user
// asked to replace the state, so once the write lands its sweep takes
// every trusted copy of the lineage written, higher serials included. A
// write that fails, or never happens, sweeps nothing.
func (s *Filesystem) conn3xForcedPersist(force bool) error {
	s.conn3xForce = force
	defer func() { s.conn3xForce = false }()
	return s.persistState(nil)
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
// refreshState, which always reads readPath: path itself, or the -state
// file of a -state/-state-out pair until the first write (#2357). If that
// file existed before this manager and is empty or doesn't parse, it
// returns the snapshot from a sidecar left by an interrupted write, when
// one can be trusted. If the file parses but a trusted sidecar of its
// lineage has a higher serial, it returns the error from conn3xNewerErr
// under the lock, and prints a hint without it. Otherwise it returns f and
// err unchanged.
func (s *Filesystem) conn3xRecover(f *statefile.File, err error) (*statefile.File, error) {
	// A split pair before its first write: path is about to be replaced
	// with what readPath holds, so a leftover beside it stops the run too.
	if s.lockID != "" && s.readPath != s.path && s.backupFile != nil {
		if nerr := s.conn3xNewerErr(s.path, s.backupFile); nerr != nil {
			return nil, nerr
		}
	}
	if err == nil {
		// Only under the lock: without it, a running write's sidecar sits
		// beside the file it is about to replace (#2353).
		if s.lockID == "" {
			s.conn3xHint(f)
			return f, nil
		}
		if nerr := s.conn3xNewerErr(s.readPath, f); nerr != nil {
			return nil, nerr
		}
		return f, nil
	}
	if rf, name := s.conn3xSidecar(s.readPath, true); rf != nil {
		// In a split pair writes go to path, so readPath's copy stays.
		if s.readPath == s.path {
			s.conn3xRecovered = name
		}
		return rf, nil
	}
	return f, err
}

// conn3xHint tells a reader without the lock, once per command, that a
// higher copy sits beside the file it read: it may be a run in progress or
// a leftover, and only a locked command can tell, by stopping on it. It
// goes to stderr, so the command's output and exit code don't change.
func (s *Filesystem) conn3xHint(f *statefile.File) {
	copies, _, _ := s.conn3xNewerCopies(s.readPath, f)
	if len(copies) == 0 {
		return
	}
	msg := fmt.Sprintf("%s has serial %d, but a copy of the same state beside it has a higher serial: %s. It may be a run in progress, or a leftover from one that stopped. This command read %s as it is, without the state lock; a command that takes the lock will stop on the copy and say how to settle it.",
		conn3xAbs(s.readPath), f.Serial, strings.Join(copies, ", "), conn3xAbs(s.readPath))
	if _, dup := conn3xWarned.LoadOrStore("hint "+conn3xAbs(s.readPath), true); !dup {
		conn3xWarn(msg)
	}
}

// conn3xNewerErr returns an error when a trusted sidecar of path with the
// lineage of its parseable state f has a higher serial. A write that
// stopped after its sidecar and before the truncate leaves exactly that,
// but so does a rollback of the state file, or a forced push of a lower
// serial that stopped before its sweep, and nothing on disk tells them
// apart reliably: modification times are preserved by cp -p, mv and tar,
// and lag on some file systems. So the copy is neither used nor removed,
// and every command that takes the lock stops until the user keeps one of
// the two. It runs only under the lock: a reader without it can't tell a
// leftover copy from a write in progress, and reads the file as is.
func (s *Filesystem) conn3xNewerErr(path string, f *statefile.File) error {
	copies, rm, best := s.conn3xNewerCopies(path, f)
	if best == "" {
		return nil
	}
	return fmt.Errorf("%s has serial %d, but a copy of the same state beside it has a higher serial: %s. A run may have stopped after writing the copy and before it rewrote the state file, or the state file may have been rolled back on purpose; Conn3x won't choose. Inspect them, then either use the newest copy:\n\n  cp %s %s\n\nor keep the current state:\n\n  rm %s\n\nand run the command again.",
		conn3xAbs(path), f.Serial, strings.Join(copies, ", "), conn3xQuote(best), conn3xQuote(conn3xAbs(path)), strings.Join(rm, " "))
}

// conn3xNewerCopies lists the trusted sidecars of path with f's lineage
// and a higher serial, each with its serial and quoted for rm, and the
// absolute name of the highest.
func (s *Filesystem) conn3xNewerCopies(path string, f *statefile.File) (copies, rm []string, best string) {
	stateFi, err := os.Stat(path)
	if err != nil {
		return nil, nil, ""
	}
	trust := func(fi os.FileInfo) error { return conn3xTrust(fi, stateFi) }
	var bestSerial uint64
	for _, name := range conn3xSidecarNames(path) {
		sf, err := conn3xReadNoFollow(name, s.encryption, trust)
		if err != nil || sf.Lineage != f.Lineage || sf.Serial <= f.Serial {
			// Untrusted, unrelated or superseded: the next write's sweep
			// decides, as it does when the file is healthy.
			continue
		}
		// Absolute, so the commands work from any directory (-chdir).
		abs := conn3xAbs(name)
		copies = append(copies, fmt.Sprintf("%s (serial %d)", abs, sf.Serial))
		rm = append(rm, conn3xQuote(abs))
		if best == "" || sf.Serial > bestSerial {
			best, bestSerial = abs, sf.Serial
		}
	}
	return copies, rm, best
}

// conn3xAbs returns p made absolute, or p if that fails.
func conn3xAbs(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// conn3xQuote quotes p for a POSIX shell when it needs it.
// shortcut: POSIX quoting only; PowerShell reads '...' too unless p holds a quote.
func conn3xQuote(p string) string {
	if !strings.ContainsAny(p, " \t'\"$`\\!*?[]{}()<>|&;~#") {
		return p
	}
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

// conn3xWarnOnce warns once per command: several state managers may read
// the same file.
func conn3xWarnOnce(msg string) {
	if _, dup := conn3xWarned.LoadOrStore(msg, true); !dup {
		conn3xWarn(msg)
	}
}

// conn3xBackupRead is called with the result of reading the state file in
// prepareBackupFile, which Lock runs before refreshState. A file that
// doesn't parse but has a trusted sidecar is not an error there, and is
// not kept as the backup: refreshState recovers the sidecar.
func (s *Filesystem) conn3xBackupRead(f *statefile.File, err error) (*statefile.File, error) {
	if rf, _ := s.conn3xSidecar(s.path, false); err == nil || err == statefile.ErrNoState || rf == nil {
		return f, err
	}
	log.Printf("[TRACE] statemgr.Filesystem: %s doesn't parse, but a copy can be recovered; not backing it up", s.path)
	return nil, statefile.ErrNoState
}

// conn3xSidecar returns the trusted sidecar snapshot for the state file at
// path (path or readPath) and its name, or nil. warn says whether to tell
// the user what it finds.
func (s *Filesystem) conn3xSidecar(path string, warn bool) (*statefile.File, string) {
	say := func(msg string) {
		if warn {
			conn3xWarnOnce(msg)
		} else {
			log.Printf("[TRACE] statemgr.Filesystem: %s", msg)
		}
	}
	// A file this manager created, or one that is missing, is a new state,
	// not a broken one: never fill it from a sidecar.
	if path == s.path && s.created {
		return nil, ""
	}
	stateFi, statErr := os.Stat(path)
	if statErr != nil {
		return nil, ""
	}
	trust := func(fi os.FileInfo) error { return conn3xTrust(fi, stateFi) }

	all := conn3xSidecarNames(path)
	if len(all) == 0 {
		return nil, ""
	}
	// What each copy holds, when it could be read and trusted.
	read := map[string]*statefile.File{}
	// A damaged file fails every read, state push's included, until a
	// copy is used.
	damaged := stateFi.Size() > 0
	// Every copy not used is kept until a write supersedes it; say where,
	// and how to use one. cur is the state a push would land on.
	keep := func(used string, cur *statefile.File) {
		var plain, force, copyOver, unread []string
		for _, n := range all {
			if n == used {
				continue
			}
			sf := read[n]
			n = conn3xAbs(n) // usable from any directory (-chdir)
			switch {
			case sf == nil:
				unread = append(unread, n)
			case damaged && used == "":
				copyOver = append(copyOver, n)
			// state push refuses another lineage, or a serial not above
			// the current one, without -force (#2354).
			case cur != nil && (sf.Lineage != cur.Lineage || sf.Serial <= cur.Serial):
				force = append(force, n)
			default:
				plain = append(plain, n)
			}
		}
		kept := append(append(append(append([]string{}, plain...), force...), copyOver...), unread...)
		if len(kept) == 0 {
			return
		}
		msg := fmt.Sprintf("kept state copies, which stay until you remove them or a later write of their lineage supersedes them: %s.", strings.Join(kept, ", "))
		if len(plain) > 0 {
			msg += fmt.Sprintf(" To restore %s, inspect it, then run `conn3x state push <file>`.", strings.Join(plain, " or "))
		}
		if len(force) > 0 {
			msg += fmt.Sprintf(" To restore %s, whose lineage or serial doesn't follow the current state, inspect it, then run `conn3x state push -force <file>`, which replaces the current state.", strings.Join(force, " or "))
		}
		if len(copyOver) > 0 {
			msg += fmt.Sprintf(" To restore %s, inspect it, then copy it over %s (state push can't read the damaged file).", strings.Join(copyOver, " or "), conn3xAbs(path))
		}
		if len(unread) > 0 {
			msg += fmt.Sprintf(" %s can't be read or trusted: inspect it, or delete it.", strings.Join(unread, ", "))
		}
		say(msg)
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
			say(fmt.Sprintf("not recovering %s from a copy: its backup %s can't be used to check the copy's lineage: %s", path, s.backupPath, err))
			keep("", nil)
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
		read[name] = sf
		if ref != nil && sf.Lineage != ref.Lineage {
			say(fmt.Sprintf("ignoring state copy %s: its lineage %q is not this state's %q", name, sf.Lineage, ref.Lineage))
			continue
		}
		found = append(found, sf)
		names = append(names, name)
	}
	if len(found) == 0 || (ref == nil && len(found) != 1) {
		if len(found) > 1 {
			say(fmt.Sprintf("%s is empty or damaged and %d copies of it exist with nothing to choose between them", path, len(found)))
		}
		keep("", ref)
		return nil, ""
	}
	best := 0
	for i := range found {
		if found[i].Serial > found[best].Serial {
			best = i
		}
	}
	next := "The next state write replaces the file and removes that copy."
	if path != s.path {
		next = fmt.Sprintf("Writes go to %s, so the file and the copy stay as they are.", conn3xAbs(s.path))
	}
	say(fmt.Sprintf("%s is empty or damaged, probably from an interrupted write; using the copy in %s (serial %d). %s", path, names[best], found[best].Serial, next))
	keep(names[best], found[best])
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
