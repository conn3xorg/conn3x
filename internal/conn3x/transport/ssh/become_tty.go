// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// terminalWait bounds how long runTerminal waits for su or doas to ask for
// the password, take it and start the command. A wrong password costs PAM
// a few seconds' delay, well inside it.
var terminalWait = 30 * time.Second

// prompt is how one method asks for its password on a terminal. head is
// the fixed start of the prompt, max its greatest length, and whole
// matches all of it, alone, as the method leaves it waiting for an answer.
type prompt struct {
	head  string
	max   int
	whole *regexp.Regexp
}

// prompts are the methods that read a password from a terminal, as checked
// on Debian 13 and Alpine 3.22. su's is PAM's in the C locale, on
// util-linux and shadow alike, and BusyBox's own. OpenDoas's starts with a
// carriage return and names the login user and the host, with PAM or
// without.
var prompts = map[string]prompt{
	"su":   {"Password: ", len("Password: "), regexp.MustCompile(`^Password: $`)},
	"doas": {"\rdoas (", 700, regexp.MustCompile(`^\rdoas \([^()\r\n]{1,300}@[^()\r\n]{1,300}\) password: $`)},
}

// terminalModes go with the PTY request: no echo from the start, so not
// even a method that forgets to turn it off can echo the password.
var terminalModes = gossh.TerminalModes{gossh.ECHO: 0, gossh.TTY_OP_ISPEED: 38400, gossh.TTY_OP_OSPEED: 38400}

// Requests the login shell and the root shell print for their nonces.
const (
	loginAsk = "conn3x-login?"
	rootAsk  = "conn3x-root?"
)

// doasRecordDirs are where OpenDoas keeps a persist rule's records.
var doasRecordDirs = []string{"/run/doas", "/var/run/doas"}

// runTerminal runs inner as root through su or doas, which read the
// password only from a terminal, so the session gets a PTY.
//
// The markers runTerminal reads carry random nonces that go to the host
// over the terminal, with echo off, and never in a command line, where
// any local user could read them. The login shell asks for its nonce,
// then prints a ready marker with it just before it starts su or doas;
// the root shell asks for a second nonce, then prints a start marker.
//
// The password is answered once, and only to the method's own prompt:
// only what follows the ready marker counts, so a login banner or an rc
// file printing "Password:" is never answered, and it must be the
// prompt, whole and alone, or a start of it; anything else ends the run
// unanswered. The root shell turns the terminal raw and echo off before
// its start marker; from there on nothing is answered, and the command's
// own output, prompts included, is only output. Everything before the
// start marker, where a password could show, is dropped, and an error
// quoting what the host printed has the password taken out first.
//
// Once the password has been sent, a run that ends in any way before
// the start marker, a rejection, a timeout, a cancel, records the host as
// refused, so the password isn't sent there again in this run.
//
// A PTY merges stdout and stderr, so the command's stderr goes to a
// temporary file, and its stdout is counted on its way out. After it,
// the root shell prints an end marker with both lengths and then the
// stderr; only one end marker can sit where its own stdout length says.
// The command's input is exactly len(stdin) bytes through head -c, so
// the raw terminal needs no end-of-file.
//
// su caches nothing. A doas "persist" rule records the authentication
// for the login shell that ran doas: the root shell deletes that record
// before the command starts, whatever then ends the run, and the login
// shell runs "doas -L" after doas too, as sudo -k leaves nothing.
func (b *Become) runTerminal(ctx context.Context, auth *hostAuth, inner string, stdin []byte) (res Result, err error) {
	addr := b.Client.addr
	if i := bytes.IndexFunc(b.Password, func(r rune) bool { return r < 0x20 || r == 0x7f }); i >= 0 {
		return Result{}, fmt.Errorf("%w on %s: the password from become_password_file has a control character, which a terminal would act on instead of passing to %s, so Conn3x doesn't send it", ErrBecome, addr, b.Method)
	}
	pr := prompts[b.Method]
	n1, err := nonce()
	if err != nil {
		return Result{}, err
	}
	n2, err := nonce()
	if err != nil {
		return Result{}, err
	}
	ready := []byte("conn3x-auth-" + n1 + ":")
	started := []byte("conn3x-run-" + n2 + ":")
	ended := []byte("conn3x-end-" + n2 + ":")

	input := " </dev/null"
	if len(stdin) > 0 {
		input = ""
		inner = "head -c " + strconv.Itoa(len(stdin)) + " | " + inner
	}
	root := RootPrelude
	if b.Method == "doas" {
		// $1 is the login shell, the parent the record is named for. A
		// cancel at the prompt, before this runs, can leave the empty
		// record OpenDoas opens before it asks, which vouches for nothing.
		for _, d := range doasRecordDirs {
			root += "rm -f " + Quote(d) + `/"$1"-* 2>/dev/null; `
		}
	}
	root += "printf %s " + Quote(rootAsk) + `; IFS= read -r m || exit 1; ` +
		`{ stty raw -echo -iexten && d=$(mktemp -d); } || { printf %s ` + Quote(rootSetupFailed) + `; exit 1; }; trap 'rm -rf "$d"' EXIT; ` +
		`printf 'conn3x-run-%s:' "$m"; { { ` + inner + input + ` 2>"$d/e"; echo $? >"$d/s"; } | tee /dev/fd/3 | wc -c >"$d/c"; } 3>&1; ` +
		`printf 'conn3x-end-%s:%d:%d:' "$m" $(cat "$d/c") $(wc -c <"$d/e"); cat "$d/e"; exit "$(cat "$d/s")"`
	login := "printf %s " + Quote(loginAsk) + `; IFS= read -r n || exit 1; printf 'conn3x-auth-%s:' "$n"; `
	if b.Method == "su" {
		login += "exec su -s /bin/sh root -c " + Quote(root)
	} else {
		login += "doas -- /bin/sh -c " + Quote(root) + ` conn3x "$$"; rc=$?; doas -L >/dev/null 2>&1; exit $rc`
	}
	// PAM's prompts and refusals are matched in English.
	noPty := errors.New("no terminal")
	p, err := b.Client.startSession(ctx, "command", func(s *gossh.Session) error {
		if s.RequestPty("dumb", 24, 200, terminalModes) != nil {
			return noPty
		}
		return s.Start("LC_ALL=C exec /bin/sh -c " + LoginQuote(login))
	})
	if errors.Is(err, noPty) {
		return Result{}, fmt.Errorf("%w on %s: the host refused a terminal, which %s needs to read the password; allow one for this login (PermitTTY yes in sshd_config, and no no-pty in authorized_keys)", ErrBecome, addr, b.Method)
	}
	if err != nil {
		return Result{}, err
	}
	var writing sync.WaitGroup
	defer func() {
		_ = p.session.Close()
		writing.Wait()
		_ = p.Close()
	}()

	answered, answeredAt, running := false, 0, false
	defer func() {
		if !answered || running || err == nil {
			return
		}
		// The password went out and the command never started: whatever
		// happened to it, it isn't sent to this host again.
		why := err
		if !errors.Is(err, ErrBecome) {
			why = fmt.Errorf("%w on %s: %s was sent the password from become_password_file, but the run ended before the command started (%v); Conn3x doesn't send it to this host again in this run", ErrBecome, addr, b.Method, err)
		}
		_ = auth.refuse(why)
	}()

	type exit struct {
		err  error
		over bool
	}
	var out ttyOutput
	done := make(chan exit, 1)
	limit := MaxOutput
	go func() {
		var chunk [32 << 10]byte
		for {
			k, err := p.stdout.Read(chunk[:])
			if k > 0 && !out.add(chunk[:k], limit) {
				_ = p.session.Signal(gossh.SIGKILL)
				_ = p.session.Close()
				done <- exit{over: true}
				return
			}
			if err != nil {
				break
			}
		}
		done <- exit{err: p.session.Wait()}
	}()

	// quote shows what the host printed, with the password taken out
	// before anything is escaped.
	quote := func(s []byte) string { return strconv.Quote(string(b.hide(s))) }
	// fail ends the session and explains.
	fail := func(why string) error {
		_ = p.session.Signal(gossh.SIGKILL)
		return fmt.Errorf("%w on %s: %s", ErrBecome, addr, why)
	}
	send := func(line []byte, what string) error {
		if _, err := p.stdin.Write(append(bytes.Clone(line), '\n')); err != nil {
			return fmt.Errorf("ssh %s: sending the %s: %w", addr, what, err)
		}
		return nil
	}
	tick := time.NewTicker(promptPoll)
	defer tick.Stop()
	poll := tick.C
	timeout := time.NewTimer(terminalWait)
	defer timeout.Stop()
	loginSent, rootAt := false, -1
	for {
		select {
		case <-ctx.Done():
			_ = p.session.Signal(gossh.SIGKILL)
			return Result{}, ctx.Err()
		case <-timeout.C:
			return Result{}, fail(fmt.Sprintf("%s didn't start the command within %s; the host printed %s", b.Method, terminalWait, quote(after(out.bytes(), ready))))
		case e := <-done:
			if e.over {
				return Result{}, b.Client.overOutput()
			}
			seen := out.bytes()
			_, body, ok := bytes.Cut(seen, started)
			if !ok {
				return Result{}, b.refusedBefore(seen, ready, answered, e.err)
			}
			// Only the root shell, given its nonce, prints the start marker.
			running = true
			auth.authed(b.Password)
			res, err := splitTerminal(body, ended)
			if err != nil {
				return Result{}, fmt.Errorf("ssh %s: %w", addr, err)
			}
			var exitErr *gossh.ExitError
			switch {
			case e.err == nil:
				return res, nil
			case errors.As(e.err, &exitErr):
				res.ExitCode = exitErr.ExitStatus()
				return res, nil
			default:
				return res, fmt.Errorf("ssh %s: %w", addr, e.err)
			}
		case <-poll:
			seen := out.bytes()
			if !loginSent {
				if bytes.Contains(seen, []byte(loginAsk)) {
					loginSent = true
					if err := send([]byte(n1), "marker"); err != nil {
						return Result{}, err
					}
				}
				continue
			}
			i := bytes.Index(seen, ready)
			if i < 0 {
				continue
			}
			told := seen[i+len(ready):]
			if rootAt >= 0 {
				if bytes.Contains(told[rootAt:], started) {
					// The root shell has the terminal raw: from here on
					// nothing is answered.
					poll, running = nil, true
					timeout.Stop()
					auth.authed(b.Password)
					writing.Go(func() { _, _ = p.stdin.Write(stdin) })
				}
				continue
			}
			// The root shell asks for its nonce once su or doas has let
			// it start: after the answer, or at once where none was asked.
			from := 0
			if answered {
				from = answeredAt
			}
			if j := bytes.Index(told[from:], []byte(rootAsk)); j >= 0 && (answered || j == 0) {
				rootAt = from + j + len(rootAsk)
				if err := send([]byte(n2), "marker"); err != nil {
					return Result{}, err
				}
				continue
			}
			switch {
			case answered:
				// One try only: a second prompt means the first answer
				// was wrong, and is never answered.
				again := told[answeredAt:]
				if pr.whole.Match(again[bytes.LastIndexByte(again, '\n')+1:]) {
					return Result{}, fail(b.Method + " asked for the password again, so the one from become_password_file or -become-password-file is wrong; Conn3x tries it once per host, so fix it and run again")
				}
			case pr.whole.Match(told):
				answered, answeredAt = true, len(told)
				if err := send(b.Password, b.Method+" password"); err != nil {
					return Result{}, err
				}
			case !partOf(told, pr) && !bytes.HasPrefix([]byte(rootAsk), told):
				return Result{}, fail(fmt.Sprintf("%s printed %s where its password prompt should be, so Conn3x didn't answer it", b.Method, quote(told)))
			}
		}
	}
}

// nonce is 16 random hex digits.
func nonce() (string, error) {
	var n [8]byte
	if _, err := rand.Read(n[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(n[:]), nil
}

// rootSetupFailed is what the root shell prints when it can't make the
// terminal raw or the stderr file, so that isn't taken for a refusal.
const rootSetupFailed = "conn3x: the root shell couldn't set up the terminal (stty) or a temporary file (mktemp)"

// partOf reports whether told could still become pr: it is the start of
// its head, or starts with it and is one line short enough to be it.
func partOf(told []byte, pr prompt) bool {
	if len(told) <= len(pr.head) {
		return bytes.HasPrefix([]byte(pr.head), told)
	}
	return bytes.HasPrefix(told, []byte(pr.head)) && len(told) < pr.max && !bytes.ContainsAny(told, "\n")
}

// after is what follows the first marker in seen, or nothing.
func after(seen, marker []byte) []byte {
	if _, a, ok := bytes.Cut(seen, marker); ok {
		return a
	}
	return nil
}

// refusedBefore explains a session that ended before the command started.
// An answered prompt that ended there is a rejected password; runTerminal
// records it, so no later Run sends it again.
func (b *Become) refusedBefore(seen, ready []byte, answered bool, exitErr error) error {
	told := bytes.TrimSpace(after(seen, ready))
	if bytes.Contains(told, []byte(rootSetupFailed)) {
		return fmt.Errorf("%w on %s: %s accepted the password, but %s", ErrBecome, b.Client.addr, b.Method, rootSetupFailed[len("conn3x: "):])
	}
	if answered {
		why := "it exited"
		if len(told) > 0 {
			why = "it said " + strconv.Quote(string(b.hide(told)))
		}
		return (fmt.Errorf("%w on %s: %s rejected the password from become_password_file or -become-password-file (%s); Conn3x tries it once per host, so fix it and run again", ErrBecome, b.Client.addr, b.Method, why))
	}
	if b.Method == "doas" {
		if err := DoasFailure(told, b.Client.addr); err != nil {
			return err
		}
	}
	if len(told) == 0 {
		told = bytes.TrimSpace(seen)
	}
	return fmt.Errorf("%w on %s: %s exited before asking for the password (%v): %s", ErrBecome, b.Client.addr, b.Method, exitErr, strconv.Quote(string(b.hide(told))))
}

// hide takes the password out of what the host printed.
func (b *Become) hide(s []byte) []byte {
	if len(b.Password) == 0 {
		return s
	}
	return bytes.ReplaceAll(s, b.Password, []byte("<hidden>"))
}

// splitTerminal splits what the root shell printed after the start
// marker, "stdout, end marker, len(stdout):len(stderr):, stderr", into
// stdout and stderr. Exactly one end marker may fit: it must sit at the
// offset its own stdout length gives, with exactly its stderr length
// after it. None fitting, or more than one, is an error.
func splitTerminal(body, ended []byte) (Result, error) {
	var res Result
	fits := 0
	for i := 0; ; {
		j := bytes.Index(body[i:], ended)
		if j < 0 {
			break
		}
		at := i + j
		i = at + 1
		rest := body[at+len(ended):]
		outLen, rest, ok1 := cutNumber(rest)
		errLen, stderr, ok2 := cutNumber(rest)
		if ok1 && ok2 && outLen == at && errLen == len(stderr) {
			fits++
			res = Result{Stdout: body[:at], Stderr: stderr}
		}
	}
	switch fits {
	case 1:
		return res, nil
	case 0:
		return Result{}, errors.New("the root shell ended before the command's output was all printed")
	}
	return Result{}, errors.New("the root shell's output has more than one end marker that fits, so Conn3x can't tell the command's output from its errors")
}

// cutNumber reads a number as printf %d prints it, decimal digits with no
// leading zero, and a colon off the front of s.
func cutNumber(s []byte) (int, []byte, bool) {
	digits, rest, ok := bytes.Cut(s, []byte(":"))
	if !ok || len(digits) == 0 || len(digits) > 12 || len(digits) > 1 && digits[0] == '0' {
		return 0, nil, false
	}
	n := 0
	for _, c := range digits {
		if c < '0' || c > '9' {
			return 0, nil, false
		}
		n = n*10 + int(c-'0')
	}
	return n, rest, true
}

// ttyOutput is what a PTY session has printed so far, safe to add to and
// read at once.
type ttyOutput struct {
	mu  sync.Mutex
	buf []byte
}

// add appends p, and is false, keeping nothing, past limit.
func (o *ttyOutput) add(p []byte, limit int) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.buf)+len(p) > limit {
		return false
	}
	o.buf = append(o.buf, p...)
	return true
}

func (o *ttyOutput) bytes() []byte {
	o.mu.Lock()
	defer o.mu.Unlock()
	return bytes.Clone(o.buf)
}
