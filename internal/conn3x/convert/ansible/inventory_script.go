// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// An inventory script that takes longer than scriptTimeout, or prints more
// than maxScriptOutput, is an error rather than a run that hangs or fills
// memory. Ansible sets neither limit. scriptTimeout is a var for tests.
var scriptTimeout = 60 * time.Second

const (
	maxScriptOutput = 64 << 20
	maxScriptStderr = 64 << 10
	stderrLines     = 10
)

// isScript reports whether path is an inventory script to run: a regular
// file with an execute bit, as ansible-core's script plugin asks
// os.access(path, os.X_OK). Windows has no execute bit, and Ansible doesn't
// run there, so a file there is never run as a script.
func isScript(path string) bool {
	st, err := os.Stat(path)
	return runtime.GOOS != "windows" && err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0
}

// readScript reads an inventory script into inv, as ansible-core's script
// plugin does: it runs path --list and reads the JSON it prints, an object
// of groups, each with hosts, vars and children. Host variables come from
// _meta.hostvars or, when there's no _meta, from path --host <name> run
// once a host. A script that doesn't start is an *fs.PathError, so the
// caller can read the file as INI or YAML instead. Errors name variables' hosts and
// keys, never their values, which can be secrets.
func (inv *Inventory) readScript(path string) error {
	out, err := runInventoryScript(path, "--list")
	if err != nil {
		return err
	}
	root, err := scriptJSON(out)
	if err != nil {
		return fmt.Errorf("inventory script %s --list: %w", path, err)
	}
	fail := func(format string, a ...any) error {
		return fmt.Errorf("inventory script %s --list: "+format, append([]any{path}, a...)...)
	}
	var meta *yaml.Node
	var hosts []string
	seen := map[string]bool{}
	for i := 0; i+1 < len(root.Content); i += 2 {
		name, g := root.Content[i].Value, root.Content[i+1]
		if name == "_meta" {
			meta = g
			continue
		}
		var hostList, vars, children *yaml.Node
		switch m := mapping(g); {
		case g.Kind != yaml.MappingNode:
			// Ansible reads a bare list as the group's hosts.
			hostList = g
		case m["hosts"] == nil && m["vars"] == nil && m["children"] == nil:
			// And an object with none of the three keys as one host,
			// named for the group, with the object as its variables.
			hostList, vars = &yaml.Node{Kind: yaml.SequenceNode, Content: []*yaml.Node{{Kind: yaml.ScalarNode, Value: name}}}, g
		default:
			hostList, vars, children = m["hosts"], m["vars"], m["children"]
		}
		grp := inv.group(name)
		if hostList != nil {
			if hostList.Kind != yaml.SequenceNode {
				return fail("group %q: hosts must be a list of host names", name)
			}
			for _, h := range hostList.Content {
				if h.Kind != yaml.ScalarNode {
					return fail("group %q: hosts must be a list of host names", name)
				}
				inv.AddHost(name, h.Value, nil)
				if !seen[h.Value] {
					seen[h.Value] = true
					hosts = append(hosts, h.Value)
				}
			}
		}
		if vars != nil {
			if vars.Kind != yaml.MappingNode {
				return fail("group %q: vars must be an object", name)
			}
			for k, v := range mapping(vars) {
				grp.vars[k] = scalar(v)
			}
		}
		if children != nil {
			if children.Kind != yaml.SequenceNode {
				return fail("group %q: children must be a list of group names", name)
			}
			for _, c := range children.Content {
				if c.Kind != yaml.ScalarNode {
					return fail("group %q: children must be a list of group names", name)
				}
				grp.children = append(grp.children, c.Value)
				inv.group(c.Value)
			}
		}
	}
	var hostvars map[string]*yaml.Node
	if meta != nil {
		hv := mapping(meta)["hostvars"]
		if meta.Kind != yaml.MappingNode || hv == nil || hv.Kind != yaml.MappingNode {
			return fail("_meta.hostvars must be an object of hosts' variables")
		}
		hostvars = mapping(hv)
	}
	for _, h := range hosts {
		var vars *yaml.Node
		if meta != nil {
			vars = hostvars[h]
		} else {
			out, err := runInventoryScript(path, "--host", h)
			if err != nil {
				return err
			}
			if len(bytes.TrimSpace(out)) == 0 {
				continue
			}
			if vars, err = scriptJSON(out); err != nil {
				return fmt.Errorf("inventory script %s --host %s: %w", path, h, err)
			}
		}
		if vars == nil || isNullYAML(vars) {
			continue
		}
		if vars.Kind != yaml.MappingNode {
			return fmt.Errorf("inventory script %s: host %q's variables must be an object", path, h)
		}
		for k, v := range mapping(vars) {
			inv.hostVars[h][k] = scalar(v)
		}
	}
	return nil
}

// scriptJSON parses what an inventory script printed, which must be a JSON
// object.
func scriptJSON(out []byte) (*yaml.Node, error) {
	if !json.Valid(out) {
		return nil, errors.New("it didn't print JSON")
	}
	var doc yaml.Node
	if err := parse(out, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("it printed JSON, but not an object")
	}
	return doc.Content[0], nil
}

// runInventoryScript runs path with args, with no shell between, and
// returns what it printed. A script that fails, runs past scriptTimeout or
// prints more than maxScriptOutput is an error naming its exit code, with
// the first lines of its standard error.
func runInventoryScript(path string, args ...string) ([]byte, error) {
	// An absolute path, so a bare name such as cmdb.py runs the file given
	// rather than one exec looks up on PATH.
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	what := strings.Join(append([]string{path}, args...), " ")
	ctx, cancel := context.WithTimeout(context.Background(), scriptTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, abs, args...)
	// A child the script leaves running with its output open doesn't hold
	// the read up past the timeout.
	cmd.WaitDelay = time.Second
	stdout, stderr := &cappedBuffer{max: maxScriptOutput}, &cappedBuffer{max: maxScriptStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		return nil, fmt.Errorf("inventory script %s didn't finish in %s%s", what, scriptTimeout, stderrExcerpt(stderr))
	case errors.As(err, &exit):
		return nil, fmt.Errorf("inventory script %s exited with code %d%s", what, exit.ExitCode(), stderrExcerpt(stderr))
	case err != nil:
		return nil, fmt.Errorf("can't run inventory script %s: %w", what, err)
	case stdout.over:
		return nil, fmt.Errorf("inventory script %s printed more than %d MiB", what, maxScriptOutput>>20)
	}
	return stdout.Bytes(), nil
}

// stderrExcerpt is the first lines of a script's standard error, to end an
// error message with, as Ansible shows it.
func stderrExcerpt(b *cappedBuffer) string {
	s := strings.TrimSpace(b.String())
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	if len(lines) > stderrLines {
		lines = append(lines[:stderrLines], "...")
	}
	return "; its standard error began:\n  " + strings.Join(lines, "\n  ")
}

// cappedBuffer keeps the first max bytes written to it and drops the rest,
// so a script that prints too much still runs to its end rather than
// blocking on a full pipe.
type cappedBuffer struct {
	bytes.Buffer
	max  int
	over bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); len(p) > room {
		b.over = true
		b.Buffer.Write(p[:max(room, 0)])
		return len(p), nil
	}
	return b.Buffer.Write(p)
}
