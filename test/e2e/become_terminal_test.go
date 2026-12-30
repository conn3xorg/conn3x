// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
)

type terminalVars struct {
	Port, KeyFile, KnownHosts, Method, PasswordFile, Content string
}

const (
	rootPassword   = "Root-Pass-123"
	deployPassword = "Deploy-Pass-123"
)

// TestBecomeTerminal becomes root through su, with root's password, and
// through doas, with the login user's and a persist rule, on Debian 13
// (util-linux su and OpenDoas with PAM) and Alpine 3.22 (BusyBox su and
// OpenDoas without PAM). Both read the password from a terminal (#1961).
// Every byte of the command's input arrives as sent, stdout and stderr
// stay apart, the password shows nowhere, doas leaves no persist record,
// and a wrong password is an error, tried once.
func TestBecomeTerminal(t *testing.T) {
	var input []byte
	for i := 0; i < 4; i++ {
		for b := 0; b < 256; b++ {
			input = append(input, byte(b))
		}
	}
	input = append(input, "\nPassword: \n"...)
	for _, image := range []string{"debian13", "alpine322"} {
		t.Run(image, func(t *testing.T) {
			ctx := context.Background()
			h := startHost(t, image)
			if image == "alpine322" {
				// busybox-suid is the setuid su a real install has, from
				// alpine-base; the container image has none.
				h.exec("", "sh", "-c", `apk add -q doas busybox-suid >/tmp/install.log 2>&1 || { tail -n 20 /tmp/install.log; exit 1; }
adduser -D -s /bin/sh deploy && echo 'deploy:`+deployPassword+`' | chpasswd &&
mkdir -p -m 700 /home/deploy/.ssh && cp /root/.ssh/authorized_keys /home/deploy/.ssh/ && chown -R deploy:deploy /home/deploy/.ssh`)
			} else {
				addDeploy(h, "", "")
				h.exec("", "sh", "-c", tryInstall+`try_install 'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends opendoas' >/tmp/install.log 2>&1 || { echo "install failed or hung: $?"; tail -n 20 /tmp/install.log; exit 1; }
rm /etc/sudoers.d/deploy`)
			}
			h.exec("", "sh", "-c", `echo 'root:`+rootPassword+`' | chpasswd && echo 'permit persist deploy as root' > /etc/doas.conf && chmod 400 /etc/doas.conf`)

			for method, password := range map[string]string{"su": rootPassword, "doas": deployPassword} {
				b := &ssh.Become{Client: h.dial(t, "deploy"), Method: method, Password: []byte(password)}
				for i := 0; i < 2; i++ {
					res, err := b.Run(ctx, "id -u; cat; echo err >&2; exit 3", input)
					if err != nil || !bytes.Equal(res.Stdout, append([]byte("0\n"), input...)) || string(res.Stderr) != "err\n" || res.ExitCode != 3 {
						t.Fatalf("%s run %d: stdout %q, stderr %q, exit %d, err %v", method, i, res.Stdout, res.Stderr, res.ExitCode, err)
					}
				}
				if got := h.exec("", "sh", "-c", "ls -A /run/doas 2>/dev/null; true"); got != "" {
					t.Fatalf("%s: doas left a persist record: %q", method, got)
				}
				// Cancelled mid-command, it leaves none either.
				cut, stop := context.WithTimeout(ctx, 3*time.Second)
				_, err := (&ssh.Become{Client: h.dial(t, "deploy"), Method: method, Password: []byte(password)}).Run(cut, "sleep 30", nil)
				stop()
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("%s cancelled: %v", method, err)
				}
				if got := h.exec("", "sh", "-c", "sleep 1; ls -A /run/doas 2>/dev/null; true"); got != "" {
					t.Fatalf("%s: a cancelled doas left a persist record: %q", method, got)
				}

				wrong := &ssh.Become{Client: h.dial(t, "deploy"), Method: method, Password: []byte("wrong-" + password)}
				for i := 0; i < 2; i++ {
					_, err := wrong.Run(ctx, "true", nil)
					if err == nil || !strings.Contains(err.Error(), "rejected the password") || strings.Contains(err.Error(), password) {
						t.Fatalf("%s with a wrong password, run %d: %v", method, i, err)
					}
				}
			}

			// An apply through each, with the agent on: it can't start
			// through a terminal, so the shell runs the steps.
			pwDir := t.TempDir()
			for method, password := range map[string]string{"su": rootPassword, "doas": deployPassword} {
				file := filepath.Join(pwDir, method)
				if err := os.WriteFile(file, []byte(password+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				w := newWorkdir(t, "become_terminal")
				w.env = append(w.env, "CONN3X_AGENT=on")
				w.writeAs("main.circuit.hcl", terminalVars{h.port, h.keyFile, h.knownHosts, method, file, method + " " + image})
				w.mustConn3x("init", "-no-color")
				out := w.mustConn3x("apply", "-auto-approve", "-no-color")
				if strings.Contains(out, password) {
					t.Fatalf("%s: the password is in the apply's output:\n%s", method, out)
				}
				if got := h.exec("", "stat", "-c", "%U %n", "/etc/conn3x-"+method); got != "root /etc/conn3x-"+method+"\n" {
					t.Fatalf("%s: %q", method, got)
				}
				if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
					t.Fatalf("%s: plan after apply:\n%s", method, out)
				}
			}
		})
	}
}
