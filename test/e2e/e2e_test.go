// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

// Package e2e drives the real conn3x binary against managed hosts running in
// Podman containers. Run with: go test -tags e2e ./test/e2e/...
package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"text/template"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

var conn3xBin string

// linuxImages are the test hosts that cross-distro tests run on.
var linuxImages = []string{"rocky10", "fedora45", "ubuntu2404", "debian13"}

// rpmImage reports whether an image uses dnf rather than apt.
func rpmImage(image string) bool { return image == "rocky10" || image == "fedora45" }

// tryInstall defines try_install, a shell function that runs the install
// script in $1 for up to 150 s and, when that fails or hangs, once more,
// so one bad download costs a test about 5 minutes at most. On ubuntu2404,
// apt-get has kept running for minutes after its http method died, and a
// mirror has answered mid-sync, where a second try gets through (#1427).
// On ubuntu2404 the second try starts on the next mirror in the image's
// list, as a stalled download would otherwise stall again there. That
// switch can be cut off at 60 s with the sources moved and the lists
// not yet fetched, so an apt script given to try_install must run
// apt-get update itself before it installs, as every caller's does.
// SIGKILL goes to timeout's whole process group, apt-get included, which
// had outlived a SIGTERM; dpkg then finishes whatever the kill cut short.
//
// An attempt still running at 140 s gets hang_report first, while the
// processes are still there to look at: what each running one is doing,
// and how each exited child died (#1661). It writes to fd 3, the script's
// own stdout, so callers that send the install's output to a log still
// show it.
const tryInstall = `exec 3>&1
hang_report() {
	echo "--- install still running after 140 s:"
	ps -eo pid,ppid,stat,etime,wchan:20,args | cut -c1-200
	ps -eo pid=,stat= | while read -r p s; do
		[ -d /proc/$p ] && [ "$p" != $$ ] || continue
		case $s in
		Z*) awk -v p="$p" '{ c = $NF; printf "pid %s exited: status %d, signal %d\n", p, int(c / 256) % 256, c % 128 }' /proc/$p/stat ;;
		R*) { echo "pid $p wchan: $(cat /proc/$p/wchan) syscall: $(cat /proc/$p/syscall)"; cat /proc/$p/stack; ls -l /proc/$p/fd; } 2>&1 ;;
		esac
	done
	dmesg 2>&1 | tail -n 20
}
try_once() {
	timeout -s KILL 150 sh -c "$1" 3>&- & t=$!
	{
		i=0
		while [ $i -lt 140 ] && kill -0 $t 2>/dev/null; do sleep 1; i=$((i + 1)); done
		! kill -0 $t 2>/dev/null || hang_report >&3 2>&1
	} & w=$!
	wait $t; s=$?
	wait $w
	return $s
}
try_install() {
	try_once "$1" && return
	echo "install failed or hung ($?), trying once more"
	sleep 10
	! command -v dpkg >/dev/null || dpkg --configure -a
	[ ! -r /etc/apt/conn3x-mirrors.txt ] || timeout -s KILL 60 env CONN3X_APT_NEXT_MIRROR=1 apt-get -q update >/dev/null || :
	try_once "$1"
}
`

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "conn3x-e2e-bin")
	if err != nil {
		panic(err)
	}
	conn3xBin = filepath.Join(dir, "conn3x")
	_, here, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(here), "..", "..")
	// CONN3X_E2E_BUILD_FLAGS adds go build flags, such as -cover for the
	// nightly coverage run.
	args := append([]string{"scripts/build-conn3x.sh", conn3xBin}, strings.Fields(os.Getenv("CONN3X_E2E_BUILD_FLAGS"))...)
	build := exec.Command("bash", args...)
	build.Dir = root
	build.Stdout, build.Stderr = os.Stdout, os.Stderr
	if err := build.Run(); err != nil {
		panic(fmt.Sprintf("building conn3x: %v", err))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// host is a running container that accepts SSH as root with a test key.
type host struct {
	t          *testing.T
	container  string
	port       string
	keyFile    string
	knownHosts string
}

func startHost(t *testing.T, image string) *host {
	t.Helper()
	return startHostWith(t, image)
}

// startHostWith is startHost with extra podman run arguments, such as a
// mount.
func startHostWith(t *testing.T, image string, podmanArgs ...string) *host {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	imageDir := filepath.Join(filepath.Dir(here), "..", "images", image)
	tag := "localhost/conn3x-e2e-" + image
	run(t, "podman", "build", "-q", "-t", tag, imageDir)

	// Podman's default capabilities differ between versions. A real host's
	// root can read /etc/shadow (DAC_OVERRIDE) and write audit records, and
	// PAM needs both to let non-root users log in, so grant them explicitly.
	args := append([]string{"run", "-d", "--rm", "--systemd=always",
		"--cap-add", "DAC_OVERRIDE,AUDIT_WRITE", "-p", "127.0.0.1::22"}, podmanArgs...)
	id := strings.TrimSpace(run(t, "podman", append(args, tag)...))
	t.Cleanup(func() {
		if t.Failed() {
			// Show what sshd and the rest of the host logged, to explain the failure.
			// The Leap image runs sshd without systemd, so it has no journalctl.
			out, _ := exec.Command("podman", "exec", id, "sh", "-c",
				"if command -v journalctl >/dev/null; then journalctl --no-pager -n 80; else echo 'no journalctl on this image'; fi").CombinedOutput()
			t.Logf("journal from %s:\n%s", image, out)
			diag, _ := exec.Command("podman", "exec", id, "sh", "-c",
				"ls -ln /etc/shadow /etc/passwd /usr/sbin/unix_chkpwd; grep -E '^Cap(Eff|Bnd)' /proc/self/status; cat /proc/self/uid_map").CombinedOutput()
			t.Logf("host details:\n%s", diag)
		}
		_ = exec.Command("podman", "rm", "-f", id).Run()
	})
	mapping := strings.TrimSpace(run(t, "podman", "port", id, "22/tcp"))
	h := &host{t: t, container: id, port: mapping[strings.LastIndex(mapping, ":")+1:]}

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := gossh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	h.keyFile = filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(h.keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	signer, _ := gossh.NewSignerFromKey(priv)
	h.exec(string(gossh.MarshalAuthorizedKey(signer.PublicKey())), "sh", "-c", "cat > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys")

	// Let systemd finish booting first: services that start late can
	// restart sshd and drop a connection mid-handshake.
	_ = exec.Command("podman", "exec", id, "timeout", "60", "systemctl", "is-system-running", "--wait").Run()

	// Wait for sshd, then record its key the way an admin would.
	var keys string
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		out, err := exec.Command("ssh-keyscan", "-t", "ed25519", "-p", h.port, "127.0.0.1").Output()
		if err == nil && len(bytes.TrimSpace(out)) > 0 {
			keys = string(out)
			break
		}
	}
	if keys == "" {
		t.Fatal("sshd did not come up within 60s")
	}
	h.knownHosts = filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(h.knownHosts, []byte(keys), 0o600); err != nil {
		t.Fatal(err)
	}
	return h
}

// hostExecTimeout bounds one command on a test host, and one conn3x run, well inside go test's
// own timeout, so a hang fails with the command's output so far instead of
// a goroutine dump with none (#1593's apt-get hung 36 minutes unseen).
var hostExecTimeout = 15 * time.Minute

func (h *host) exec(stdin string, args ...string) string {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), hostExecTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "podman", append([]string{"exec", "-i", h.container}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		// What each process is still doing, as try_install's hang_report
		// shows (#1906). ps gets its own deadline, in case it hangs too.
		psCtx, psCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer psCancel()
		ps, _ := exec.CommandContext(psCtx, "podman", "exec", h.container, "ps", "-eo", "pid,ppid,stat,etime,wchan:20,args").CombinedOutput()
		h.t.Fatalf("podman exec %v: still running after %s; output so far:\n%s\nprocesses on the host:\n%s%s", args, hostExecTimeout, out, ps, runnerKernelLog())
	}
	if err != nil {
		h.t.Fatalf("podman exec %v: %v\n%s%s", args, err, out, runnerKernelLog())
	}
	return string(out)
}

// runnerKernelLog returns the runner's kernel messages about processes
// that were killed or crashed, such as a seccomp kill (audit type=1326) or
// the OOM killer, which a container can't read for itself (#1661). It
// needs Linux and passwordless sudo, as GitHub's runners have.
func runnerKernelLog() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	out, _ := exec.Command("sh", "-c", `sudo -n dmesg --ctime 2>&1 | grep -iE 'type=1326|killed process|out of memory|oom-kill|segfault|traps:|general protection|apt-get|http' | tail -n 40`).CombinedOutput()
	return "\nrunner kernel log, filtered:\n" + string(out)
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

// workdir renders a testdata template into a fresh working directory.
type workdir struct {
	t   *testing.T
	dir string
	tpl *template.Template
	// env is added to conn3x's environment, after the test's own, so it
	// can override CONN3X_AGENT.
	env []string
	// bin is the conn3x to run; empty means the one TestMain built.
	bin string
}

func newWorkdir(t *testing.T, name string) *workdir {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(here), "testdata", name, "*.tmpl"))
	if len(matches) != 1 {
		t.Fatalf("testdata/%s needs exactly one template, found %v", name, matches)
	}
	tpl := template.Must(template.ParseFiles(matches[0]))
	return &workdir{t: t, dir: t.TempDir(), tpl: tpl}
}

func (w *workdir) write(data any) {
	w.t.Helper()
	var b bytes.Buffer
	if err := w.tpl.Execute(&b, data); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.dir, "main.tf"), b.Bytes(), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

func (w *workdir) conn3x(args ...string) (string, int) {
	w.t.Helper()
	bin := conn3xBin
	if w.bin != "" {
		bin = w.bin
	}
	// Bounded like h.exec: an apply whose package step hung on apt ran
	// 33 minutes into go test's timeout with no output (#1651's e2e).
	ctx, cancel := context.WithTimeout(context.Background(), hostExecTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = w.dir
	cmd.Env = append(os.Environ(), "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1", "TF_CLI_CONFIG_FILE=")
	cmd.Env = append(cmd.Env, w.env...)
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		w.t.Fatalf("conn3x %v: still running after %s; output so far:\n%s", args, hostExecTimeout, out)
	}
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	} else if err != nil {
		w.t.Fatalf("running conn3x %v: %v", args, err)
	}
	return string(out), code
}

func (w *workdir) mustConn3x(args ...string) string {
	w.t.Helper()
	out, code := w.conn3x(args...)
	if code != 0 {
		w.t.Fatalf("conn3x %v exited %d:\n%s", args, code, out)
	}
	return out
}
