// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"fmt"
	"math"
	"strings"

	"github.com/zclconf/go-cty/cty"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	"github.com/opentofu/opentofu/internal/conn3x/modules/fetch"
)

// What git.latest is read from in Salt 3008.6's salt/states/git.py. Any
// other argument stays for review.
var gitArgs = set("target", "rev", "depth", "user", "identity", "force_reset", "force_clone", "submodules",
	"fetch_tags", "sync_tags", "bare", "mirror", "remote", "update_head")

// argWhy says why an argument with no exact equivalent stays for review,
// where the plain "has no exact equivalent" says too little. A login is
// named, never copied.
var argWhy = map[string]string{
	"git.branch":            "sets branch, the local branch Salt checks out into, and a git step checks out the commit detached, on no branch",
	"git.https_user":        "logs in over HTTPS with https_user and https_pass, and a git step has no HTTPS login; give the host a git credential helper, or use an ssh URL and key_file. The login isn't copied here",
	"git.https_pass":        "logs in over HTTPS with https_user and https_pass, and a git step has no HTTPS login; give the host a git credential helper, or use an ssh URL and key_file. The login isn't copied here",
	"pkgrepo.keyid":         "looks its key up on a keyserver, and a repository step needs the armored key itself; save it in the state tree and convert again with key_url: salt://",
	"pkgrepo.keyserver":     "looks its key up on a keyserver, and a repository step needs the armored key itself; save it in the state tree and convert again with key_url: salt://",
	"pkgrepo.ppa":           "adds a Launchpad PPA, which Salt looks up on Launchpad, and a repository step needs the URL and key themselves",
	"pkgrepo.mirrorlist":    "sets mirrorlist, and a repository step has one baseurl",
	"pkgrepo.metalink":      "sets metalink, and a repository step has one baseurl",
	"pkgrepo.architectures": "sets architectures, and a repository step has no architecture list",
	"pkgrepo.disabled":      "sets disabled, and a repository step always enables the repository",
	"service.full_restart":  "sets full_restart, and a handler only restarts or reloads",
	"service.force":         "sets force, and a handler only restarts or reloads",
	"service.init_delay":    "sets init_delay, and a handler waits for nothing after a restart or reload",
	"service.sig":           "sets sig, which Salt finds the service's process by instead of asking its init system",
	"cmd.runas":             "sets runas, and Salt runs the command and its guards in that user's login environment and home, where a command step's user keeps root's environment and checks the guards as root",
	"cmd.shell":             "sets shell, and a command step always runs /bin/sh",
}

// gitState makes git.latest a git step. Both check out what rev names on
// the remote each run, so a moving branch moves both.
func gitState(d *decl, s *step, repo string) string {
	str := func(k string) (string, string) {
		n := d.get(k)
		if null(n) {
			return "", ""
		}
		v, ok := text1(n)
		if !ok || v == "" {
			return "", fmt.Sprintf("sets %s to %s, which isn't text Salt's YAML reads as text; quote it", k, n.Value)
		}
		return v, ""
	}
	// Each of these must be as Salt's default leaves it.
	for _, c := range []struct {
		k   string
		def bool
		why string
	}{
		{"bare", false, "makes a bare clone, which has no checkout for a git step to keep"},
		{"mirror", false, "makes a mirror, which has no checkout for a git step to keep"},
		{"force_clone", false, "empties a target that isn't a checkout and clones into it, where a git step stops"},
		{"update_head", true, "sets update_head: False, which fetches without moving the checkout, and a git step always moves it"},
	} {
		v, why := flag(d, c.k, c.def)
		switch {
		case why != "":
			return why
		case v != c.def:
			return c.why
		}
	}
	if r, why := str("remote"); why != "" {
		return why
	} else if r != "" && r != "origin" {
		return "names its remote " + r + ", and a git step's remote is origin"
	}
	g := fetch.Git{Repo: repo}
	var why string
	if g.Dest, why = str("target"); why != "" {
		return why
	} else if g.Dest == "" {
		return "has no target, which Salt requires"
	}
	if g.Ref, why = str("rev"); why != "" {
		return why
	} else if g.Ref == "HEAD" {
		g.Ref = "" // the step's default, the remote's HEAD
	}
	depth, ok, why := wholeNumber(d, "depth")
	if why != "" {
		return why
	}
	if ok {
		if depth < 1 || depth > math.MaxInt32 {
			return fmt.Sprintf("sets depth to %d, and a git step takes a whole number from 1", depth)
		}
		g.Depth = int(depth)
	}
	if g.User, why = str("user"); why != "" {
		return why
	}
	if n := d.get("identity"); !null(n) {
		if n.Kind == yaml.SequenceNode && len(n.Content) == 1 {
			n = n.Content[0]
		}
		v, ok := text1(n)
		switch {
		case !ok:
			return "lists more than one identity, or one that isn't text, and a git step takes one key_file"
		case strings.HasPrefix(v, "salt://"):
			return "fetches its identity from the Salt file server, and a git step's key_file is a path on the host"
		}
		g.KeyFile = v
		// salt/templates/git/ssh-id-wrapper runs ssh -oStrictHostKeyChecking=no.
		s.notes = append(s.notes, "Salt's ssh wrapper skips the host key check; a git step checks it. Add a known_hosts step for the server before this one.")
	}
	sub, why := flag(d, "submodules", false)
	if why != "" {
		return why
	}
	g.Submodules = sub
	const login = "has a name that looks like it holds a secret, such as a password in its URL, and a git step's repo is in plans and state; use an ssh key or a git credential helper on the host"
	// Before Validate, whose errors quote the repo and target.
	switch {
	case convert.SecretURL(repo) || convert.CommandURLSecret(repo):
		return "has a secret in its name's query or fragment, such as a token or a signed URL's signature, and a git step's repo is in plans and state; use an ssh key or a git credential helper on the host"
	case secretText(g.Dest) || convert.SecretURL(g.Dest):
		return "has a target that looks like it holds a secret, and a git step's target is in plans and state; move the secret out of it"
	}
	if err := g.Validate(); err != nil {
		if strings.Contains(err.Error(), fmt.Sprintf("%q", repo)) && convert.SecretValue.MatchString(repo) {
			return login
		}
		return "can't be a git step: " + err.Error()
	}
	// Validate refuses any login in an http(s) URL; this catches the rest.
	if convert.SecretValue.MatchString(repo) {
		return login
	}
	for _, a := range [][2]string{{"dest", g.Dest}, {"ref", g.Ref}, {"key_file", g.KeyFile}, {"user", g.User}} {
		if a[1] != "" {
			s.attrs = append(s.attrs, [2]any{a[0], a[1]})
		}
	}
	if g.Depth > 0 {
		s.attrs = append(s.attrs, [2]any{"depth", cty.NumberIntVal(depth)})
	}
	if sub {
		s.attrs = append(s.attrs, [2]any{"submodules", cty.True})
		s.notes = append(s.notes, "Salt updates submodules only when it clones or moves the checkout; a git step also puts back submodules that drifted.")
	}
	sync, why := flag(d, "sync_tags", true)
	if why != "" {
		return why
	}
	note := "Salt keeps HEAD on a local branch, for a tag or commit the one it cloned reset to it; a git step checks the commit out detached."
	if sync {
		note = strings.TrimSuffix(note, ".") + ", and keeps local tags the remote no longer has, which Salt deletes."
	}
	s.notes = append(s.notes, note)
	if tags, why := flag(d, "fetch_tags", true); why != "" {
		return why
	} else if !tags && g.Depth == 0 {
		s.notes = append(s.notes, "Salt fetches without tags (fetch_tags: False); a git step fetches every tag.")
	}
	// force_reset: True, False or remote-changes, checked in latest.
	reset := "False"
	if n := d.get("force_reset"); scalarIs(n, "remote-changes") {
		reset = "remote-changes"
	} else if b, why := flag(d, "force_reset", false); why != "" {
		return why
	} else if b {
		reset = "True"
	}
	switch reset {
	case "False":
		s.notes = append(s.notes, "Salt stops when the remote moved by more than a fast-forward, or moved while the checkout has local changes; a git step checks out the new commit, discarding changes to tracked files.")
	case "True":
		s.notes = append(s.notes, "Salt also discards local changes to a checkout that's already at the commit (force_reset: True); a git step leaves them until the commit moves.")
	}
	return ""
}
