// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package modules

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

// The su fallback ends options before the user, so a user that starts
// with - can't become an option to su, which would then stay root.
func TestAsUserSuEndsOptions(t *testing.T) {
	line := AsUser("app", "id -un")
	if !strings.Contains(line, `"$su" -s "$sh" -- 'app' -c `) {
		t.Fatalf("su fallback doesn't pass -- before the user:\n%s", line)
	}
	if strings.Contains(line, `"$sh" 'app'`) {
		t.Fatalf("su fallback still takes the user without --:\n%s", line)
	}
}

// shells is every sh the test can find, each as the words that start it.
func shells() [][]string {
	out := [][]string{{"sh"}}
	for _, s := range []string{"dash", "bash", "busybox"} {
		if _, err := exec.LookPath(s); err == nil {
			out = append(out, []string{s})
		}
	}
	for i := range out {
		if out[i][0] == "busybox" {
			out[i] = append(out[i], "sh")
		}
	}
	return out
}

// envRun runs script under shell with environ, in a directory holding a
// file named PIP_Q, so a name such as PIP_* would match it if the wrapper
// let the shell expand it.
func envRun(t *testing.T, shell, environ []string) func(script string) string {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "PIP_Q"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return func(script string) string {
		t.Helper()
		cmd := exec.Command(shell[0], append(shell[1:], "-c", script)...)
		cmd.Env, cmd.Dir = environ, dir
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", shell, err)
		}
		return "\n" + string(out)
	}
}

// checkEnv runs wrap("env") under every sh and checks that each of gone is
// unset and each of kept still set, if sh passed it on at all: dash drops
// names that aren't shell names itself, and the script runs again under
// the host's sh, so only what sh passes on can be kept.
func checkEnv(t *testing.T, wrap func(string) string, environ, gone, kept []string) {
	t.Helper()
	environ = append(os.Environ(), environ...)
	for _, shell := range shells() {
		run := envRun(t, shell, environ)
		before, env := run("exec sh -c env"), run(wrap("env"))
		for _, g := range gone {
			if strings.Contains(env, "\n"+g) {
				t.Errorf("%s: %s still set", shell, g)
			}
		}
		for _, k := range kept {
			if strings.Contains(before, "\n"+k) && !strings.Contains(env, "\n"+k) {
				t.Errorf("%s: %q dropped:\n%s", shell, k, env)
			}
		}
		// bash as sh passes the odd names on, so the test proves something.
		if shell[0] == "bash" && !strings.Contains(run("env"), "\nPIP_CACHE-DIR=") {
			t.Error("bash didn't pass PIP_CACHE-DIR on, so nothing was tested")
		}
	}
}

// WithoutCallerPythonEnv drops what the caller's environment says to pip
// and pipx about where things go, keeps the index settings in any spelling
// pip reads, and keeps everything else, including a value spread over
// lines. Names that aren't shell names are dropped too, which unset can't
// do under bash as sh or busybox, and PIP_* isn't expanded as a pattern.
func TestWithoutCallerPythonEnv(t *testing.T) {
	checkEnv(t, WithoutCallerPythonEnv, []string{
		"PIPX_HOME=/tmp/elsewhere", "PIPX_BIN_DIR=/tmp/bin", "PIP_CONFIG_FILE=/tmp/pip.conf", "PIP_TARGET=/tmp/t",
		"PIP_CACHE-DIR=/tmp/c", "PIP_cache_dir=/tmp/c", "PIP_A B=1", "PIP_*=1",
		"PIP_INDEX_URL=https://mirror/simple", "PIP_index-url=https://mirror/simple", "PIP_--trusted_host=mirror",
		"PIP_EXTRA_INDEX_URL=https://m2", "PIP_FIND_LINKS=/w", "PIP_NO_INDEX=1", "PIP_CERT=/c", "PIP_CLIENT_CERT=/cc", "PIP_PROXY=http://p",
		"XDG_DATA_HOME=/tmp/x", "XDG_CONFIG_DIRS=/tmp/x", "PYTHONPATH=/tmp/p", "VIRTUAL_ENV=/tmp/v",
		"PIPXY=kept", "B=kept", "KEEP=PIP_X=1\nPIP_Y=2", "PIP_Z=a\nB=dropped?",
	}, []string{"PIPX_HOME=", "PIPX_BIN_DIR=", "PIP_CONFIG_FILE=", "PIP_TARGET=", "PIP_CACHE-DIR=", "PIP_cache_dir=", "PIP_A B=", "PIP_*=",
		"XDG_DATA_HOME=", "XDG_CONFIG_DIRS=", "PYTHONPATH=", "VIRTUAL_ENV=", "PIP_Z="},
		[]string{"PIP_INDEX_URL=https://mirror/simple", "PIP_index-url=https://mirror/simple", "PIP_--trusted_host=mirror",
			"PIP_EXTRA_INDEX_URL=", "PIP_FIND_LINKS=", "PIP_NO_INDEX=", "PIP_CERT=", "PIP_CLIENT_CERT=", "PIP_PROXY=",
			"PIPXY=kept", "B=kept", "KEEP=PIP_X=1\nPIP_Y=2"})
}

// WithoutCallerRubyEnv drops what tells gem where to install or which
// configuration to read, and what loads code into Ruby.
func TestWithoutCallerRubyEnv(t *testing.T) {
	checkEnv(t, WithoutCallerRubyEnv, []string{
		"GEM_HOME=/tmp/g", "GEM_PATH=/tmp/g", "GEMRC=/tmp/rc", "GEM_SPEC_CACHE=/tmp/s", "RUBYOPT=-r/tmp/x.rb", "RUBYLIB=/tmp/l",
		"RUBYGEMS_GEMDEPS=/tmp/Gemfile", "BUNDLE_GEMFILE=/tmp/Gemfile", "XDG_DATA_HOME=/tmp/x", "PIP_CACHE-DIR=/tmp/c",
		"SSL_CERT_FILE=/etc/ca.pem", "https_proxy=http://p", "GEMS=kept",
	}, []string{"GEM_HOME=", "GEM_PATH=", "GEMRC=", "GEM_SPEC_CACHE=", "RUBYOPT=", "RUBYLIB=", "RUBYGEMS_GEMDEPS=", "BUNDLE_GEMFILE=", "XDG_DATA_HOME="},
		[]string{"SSL_CERT_FILE=", "https_proxy=", "GEMS=kept", "PIP_CACHE-DIR="})
}

// WithoutCallerNodeEnv drops what tells npm where to install or which
// configuration to read, in any case npm reads it, and what loads code
// into Node.js, and keeps the registry and how npm reaches it.
func TestWithoutCallerNodeEnv(t *testing.T) {
	checkEnv(t, WithoutCallerNodeEnv, []string{
		"NODE_OPTIONS=--require /tmp/x.js", "NODE_PATH=/tmp/n", "npm_config_prefix=/tmp/p", "Npm_Config_Prefix=/tmp/p",
		"NPM_CONFIG_USERCONFIG=/tmp/rc", "npm_config_globalconfig=/tmp/rc", "npm_config_cache=/tmp/c", "PREFIX=/tmp/p", "DESTDIR=/tmp/d", "XDG_CONFIG_HOME=/tmp/x",
		"npm_config_registry=https://mirror/", "NPM_CONFIG_REGISTRY=https://mirror/", "npm_config_@corp:registry=https://corp/",
		"npm_config_//mirror/:_authToken=t", "npm_config_cafile=/etc/ca.pem", "NPM_CONFIG_STRICT_SSL=true", "npm_config_https_proxy=http://p",
		"NODE_EXTRA_CA_CERTS=/etc/ca.pem", "PIP_CACHE-DIR=/tmp/c", "NODES=kept",
	}, []string{"NODE_OPTIONS=", "NODE_PATH=", "npm_config_prefix=", "Npm_Config_Prefix=", "NPM_CONFIG_USERCONFIG=", "npm_config_globalconfig=",
		"npm_config_cache=", "PREFIX=", "DESTDIR=", "XDG_CONFIG_HOME="},
		[]string{"npm_config_registry=", "NPM_CONFIG_REGISTRY=", "npm_config_@corp:registry=", "npm_config_//mirror/:_authToken=", "npm_config_cafile=",
			"NPM_CONFIG_STRICT_SSL=", "npm_config_https_proxy=", "NODE_EXTRA_CA_CERTS=", "PIP_CACHE-DIR=", "NODES=kept"})
}

// Without env, sed or tr the list of names can't be built, so the wrapper
// stops rather than run the script with the caller's environment. A
// busybox built standalone, as Ubuntu's busybox-static is, finds them as
// applets with no PATH at all; there the names must still be dropped. The
// script runs in the sh found on safePath, which isn't busybox, so it
// lists its environment with export -p, not env.
func TestWithoutCallerEnvFailsClosed(t *testing.T) {
	for _, shell := range shells() {
		bin := t.TempDir()
		for _, tool := range []string{"env", "sed", "tr"} {
			run := func(script string) (string, string, error) {
				cmd := exec.Command(shell[0], append(shell[1:], "-c", script)...)
				cmd.Env = []string{"PATH=" + bin, "PIPX_HOME=/tmp/elsewhere", "PIP_INDEX_URL=https://mirror/simple"}
				var stderr strings.Builder
				cmd.Stderr = &stderr
				out, err := cmd.Output()
				return string(out), stderr.String(), err
			}
			if _, _, err := run("command -v " + tool); err == nil {
				out, stderr, err := run(WithoutCallerPythonEnv("echo ran; export -p"))
				if err != nil || !strings.Contains(out, "ran") || strings.Contains(out, "PIPX_HOME=") || !strings.Contains(out, "PIP_INDEX_URL=") {
					t.Errorf("%s with %s built in: err %v, out %q, stderr %q", shell, tool, err, out, stderr)
				}
			} else if out, stderr, err := run(WithoutCallerPythonEnv("echo ran")); err == nil || strings.Contains(out, "ran") || !strings.Contains(stderr, tool+" is not installed") {
				t.Errorf("%s without %s: err %v, out %q, stderr %q", shell, tool, err, out, stderr)
			}
			p, err := exec.LookPath(tool)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(p, filepath.Join(bin, tool)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A run as another user starts clean: the caller's loader, OpenSSL, git and
// build variables don't reach it, nor anything else off the allow-list,
// PATH is the safe default, and the locale, proxies, certificates and pip
// and npm index settings pass. What the script exports itself, as a
// command step's environment is, still arrives. That holds whether the
// run needs no switch, or goes through runuser or su. sh, runuser and su
// come from safePath before the caller's PATH, and from the caller's PATH
// when safePath has none, as on NixOS, and are run by that full path: the
// fakes there run the command as the caller, and say they ran.
func TestAsUserCleanEnv(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	checkAsUser(t, me.Username, os.Getenv("PATH"), me.Username, nil, nil)
	checkAsUser(t, me.Username, toolBin(t), me.Username, nil, []string{"VIA_SH=1"})
	hideTools(t)
	checkAsUser(t, me.Username, toolBin(t), me.Username, []string{"VIA_SH=1"}, nil)
	checkAsUser(t, "nobody", fakeSwitch(t, "runuser", `[ "$1 $2 $3" = "-u nobody --" ] || exit 9; shift 3`), me.Username, []string{"VIA=runuser", "VIA_SH=1"}, nil)
	checkAsUser(t, "nobody", fakeSwitch(t, "su", `[ "$1 $3 $4 $5" = "-s -- nobody -c" ] || exit 9; set -- "$2" -c "$6"`), me.Username, []string{"VIA=su", "VIA_SH=1"}, nil)
}

// With neither runuser nor su, AsUser says so and fails, rather than run
// the script as the caller.
func TestAsUserNoSwitch(t *testing.T) {
	hideTools(t)
	cmd := exec.Command("sh", "-c", AsUser("nobody", "echo ran"))
	cmd.Env = []string{"PATH=" + toolBin(t)}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err == nil || strings.Contains(string(out), "ran") || !strings.Contains(stderr.String(), "neither runuser nor su is installed") {
		t.Fatalf("err %v, out %q, stderr %q", err, out, stderr.String())
	}
}

// WithoutCallerEnv runs the script with the sh look finds, by its full
// path, not whichever sh env finds on PATH: here toolBin stands in for
// safePath, and PATH has the host's sh.
func TestWithoutCallerEnvFindsSh(t *testing.T) {
	hideTools(t)
	toolPath = toolBin(t)
	cmd := exec.Command("sh", "-c", WithoutCallerPythonEnv("env"))
	if out, err := cmd.Output(); err != nil || !strings.Contains("\n"+string(out), "\nVIA_SH=1\n") {
		t.Fatalf("err %v, out %q", err, out)
	}
}

// As root, the real runuser and su switch to nobody, su when runuser
// isn't found, as on Alpine, and both start clean the same way.
func TestAsUserCleanEnvAsRoot(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to switch users")
	}
	if _, err := exec.LookPath("runuser"); err == nil {
		checkAsUser(t, "nobody", os.Getenv("PATH"), "nobody", nil, nil)
	}
	hideTools(t)
	checkAsUser(t, "nobody", toolBin(t, "su"), "nobody", []string{"VIA_SH=1"}, nil)
}

// hideTools has look skip safePath, so only what a test's PATH holds is
// found.
func hideTools(t *testing.T) {
	toolPath = "/nonexistent"
	t.Cleanup(func() { toolPath = safePath })
}

// toolBin is a directory holding what AsUser needs, and extra, and nothing
// else, so runuser isn't found unless it's named. Its sh runs the host's
// with VIA_SH=1 set. Others can reach it, so the user switched to can run
// its sh.
func toolBin(t *testing.T, extra ...string) string {
	bin := t.TempDir()
	for _, d := range []string{bin, filepath.Dir(bin)} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range append([]string{"sh", "env", "sed", "tr", "id"}, extra...) {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Fatal(err)
		}
		if tool == "sh" {
			err = os.WriteFile(filepath.Join(bin, tool), []byte("#!"+p+"\nVIA_SH=1 exec "+p+" \"$@\"\n"), 0o755)
		} else {
			err = os.Symlink(p, filepath.Join(bin, tool))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return bin
}

// fakeSwitch is a toolBin with a runuser or su of its own, which checks
// its arguments with check, which leaves the command in "$@", then runs it
// with VIA set to its name.
func fakeSwitch(t *testing.T, name, check string) string {
	bin := toolBin(t)
	script := "#!/bin/sh\n" + check + "\nVIA=" + name + " exec \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

// checkAsUser runs AsUser(u, ...) with the caller's PATH set to path, with
// /tmp/evil in front, and checks it ran as runAs with each of has set and
// none of hasnt, and started clean. What must be gone is the caller's
// value, not the name: su's PAM session sets what /etc/environment says,
// and GitHub's Ubuntu runner sets PIPX_HOME there.
func checkAsUser(t *testing.T, u, path, runAs string, has, hasnt []string) {
	t.Helper()
	wrap := func(s string) string { return AsUser(u, "export STEP_VAR='declared value'\n"+s) }
	evil := "PATH=/tmp/evil:" + path
	for _, shell := range shells() {
		env := envRun(t, shell, append(os.Environ(), "STEP_VAR=caller", evil))(wrap("env; id -un"))
		want := []string{"\nSTEP_VAR=declared value\n", "\nPATH=" + safePath + "\n", "\n" + runAs + "\n"}
		for _, h := range has {
			want = append(want, "\n"+h+"\n")
		}
		for _, w := range want {
			if !strings.Contains(env, w) {
				t.Errorf("%s as %s: no %q:\n%s", shell, u, w, env)
			}
		}
		for _, h := range hasnt {
			if strings.Contains(env, "\n"+h+"\n") {
				t.Errorf("%s as %s: %q set:\n%s", shell, u, h, env)
			}
		}
	}
	checkEnv(t, wrap, []string{
		"LD_PRELOAD=/nonexistent/x.so", "LD_LIBRARY_PATH=/tmp/l", "LD_AUDIT=/nonexistent/a.so", "OPENSSL_CONF=/tmp/o.cnf",
		"OPENSSL_ENGINES=/tmp/e", "GIT_SSH_COMMAND=touch /tmp/pwned", "GIT_CONFIG_GLOBAL=/tmp/g", "CC=/tmp/cc", "CXX=/tmp/cxx",
		"MAKEFLAGS=-j1", "TMPDIR=/tmp/t", "BASH_ENV=/tmp/b", "PYTHONPATH=/tmp/p", "PIPX_HOME=/tmp/x", "PIP_CACHE-DIR=/tmp/c", "PIP_A B=1",
		"STEP_VAR=caller", "LANG=C.UTF-8", "LC_ALL=C", "TERM=dumb", "http_proxy=http://p:3128", "HTTPS_PROXY=http://p:3128",
		"no_proxy=localhost", "ALL_PROXY=socks5://p", "SSL_CERT_FILE=/etc/ca.pem", "REQUESTS_CA_BUNDLE=/etc/ca.pem",
		"NODE_EXTRA_CA_CERTS=/etc/ca.pem", "PIP_INDEX_URL=https://mirror/simple", "PIP_CERT=/etc/ca.pem",
		"npm_config_registry=https://mirror/", evil,
	}, []string{"LD_PRELOAD=/nonexistent/x.so", "LD_LIBRARY_PATH=/tmp/l", "LD_AUDIT=/nonexistent/a.so", "OPENSSL_CONF=/tmp/o.cnf",
		"OPENSSL_ENGINES=/tmp/e", "GIT_SSH_COMMAND=touch /tmp/pwned", "GIT_CONFIG_GLOBAL=/tmp/g", "CC=/tmp/cc", "CXX=/tmp/cxx",
		"MAKEFLAGS=-j1", "TMPDIR=/tmp/t", "BASH_ENV=/tmp/b", "PYTHONPATH=/tmp/p", "PIPX_HOME=/tmp/x", "PIP_CACHE-DIR=/tmp/c",
		"PIP_A B=1", "STEP_VAR=caller", "PATH=/tmp/evil"},
		[]string{"LANG=C.UTF-8", "LC_ALL=C", "TERM=dumb", "http_proxy=", "HTTPS_PROXY=", "no_proxy=",
			"ALL_PROXY=", "SSL_CERT_FILE=", "REQUESTS_CA_BUNDLE=", "NODE_EXTRA_CA_CERTS=", "PIP_INDEX_URL=", "PIP_CERT=",
			"npm_config_registry="})
}
