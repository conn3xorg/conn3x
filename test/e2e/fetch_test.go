// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type fetchVars struct{ Port, KeyFile, KnownHosts, SHA256 string }

// helloRepo makes a one-commit bare repository on this machine and returns
// it as a tar of hello.git, with the commit's hash. The git step clones it
// over file:// inside the host, so the test doesn't depend on github.com,
// which timed out or reset the clone on CI (#2240).
func helloRepo(t *testing.T) (tarball, head string) {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=e2e", "GIT_AUTHOR_EMAIL=e2e@example.com", "GIT_AUTHOR_DATE=2012-03-06T23:06:50Z",
			"GIT_COMMITTER_NAME=e2e", "GIT_COMMITTER_EMAIL=e2e@example.com", "GIT_COMMITTER_DATE=2012-03-06T23:06:50Z",
			"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q", "-b", "master", "src")
	if err := os.WriteFile(filepath.Join(dir, "src", "README"), []byte("Hello World!\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("-C", "src", "add", "README")
	git("-C", "src", "commit", "-q", "-m", "first")
	git("clone", "-q", "--bare", "src", "hello.git")
	var buf bytes.Buffer
	cmd := exec.Command("tar", "-C", dir, "-cf", "-", "hello.git")
	cmd.Stdout = &buf
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	return buf.String(), git("-C", "src", "rev-parse", "HEAD")
}

func TestDownloadArchiveGit(t *testing.T) {
	resp, err := http.Get("https://nginx.org/keys/nginx_signing.key")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	sum := hex.EncodeToString(digest[:])

	repo, head := helloRepo(t)
	for _, image := range linuxImages {
		t.Run(image, func(t *testing.T) {
			h := startHost(t, image)
			h.exec("", "mkdir", "-p", "/srv/repos")
			h.exec(repo, "tar", "-C", "/srv/repos", "-xf", "-")
			// tar keeps this machine's uid, and git refuses a repository
			// another user owns.
			h.exec("", "chown", "-R", "0:0", "/srv/repos/hello.git")
			w := newWorkdir(t, "fetch")
			w.writeAs("main.circuit.hcl", fetchVars{h.port, h.keyFile, h.knownHosts, sum})
			w.mustConn3x("init", "-no-color")
			w.mustConn3x("apply", "-auto-approve", "-no-color")

			if got := h.exec("", "sh", "-c", "sha256sum /opt/conn3x/nginx.key | cut -d' ' -f1; stat -c %a /opt/conn3x/nginx.key"); got != sum+"\n600\n" {
				t.Fatalf("download = %q", got)
			}
			h.exec("", "test", "-s", "/opt/conn3x/unpacked/passwd")
			if got := strings.TrimSpace(h.exec("", "git", "-C", "/srv/hello", "rev-parse", "HEAD")); got != head {
				t.Fatalf("checkout at %s", got)
			}
			if out := w.mustConn3x("plan", "-no-color"); !strings.Contains(out, "No changes.") {
				t.Fatalf("plan after apply:\n%s", out)
			}

			// A wrong checksum fails the apply and leaves the good file alone.
			w.writeAs("main.circuit.hcl", fetchVars{h.port, h.keyFile, h.knownHosts, strings.Repeat("0", 64)})
			if out, code := w.conn3x("apply", "-auto-approve", "-no-color"); code == 0 || !strings.Contains(out, "checksum mismatch") {
				t.Fatalf("apply with a wrong checksum exited %d:\n%s", code, out)
			}
			if got := h.exec("", "sh", "-c", "sha256sum /opt/conn3x/nginx.key | cut -d' ' -f1"); got != sum+"\n" {
				t.Fatalf("the good file was replaced: %q", got)
			}
		})
	}
}
