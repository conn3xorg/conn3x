// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ansible

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/transport/ssh"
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
// once a host. Only a --list that the system can't execute, ENOEXEC, wraps
// that error, so the caller can read the file as INI or YAML instead. Errors
// name variables' hosts and keys, never their values, which can be secrets.
func (inv *Inventory) readScript(path string) error {
	if inv.notify != nil {
		// Said before it runs, so -i on a directory never runs a file unseen.
		fmt.Fprintf(inv.notify, "Running inventory script %s\n", path)
	}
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
				if h.Tag != "!!str" {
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
			def := map[string]string{}
			for k, v := range mapping(vars) {
				grp.vars[k] = scalar(v)
				def[k] = valueText(v)
			}
			inv.defs = append(inv.defs, def)
		}
		if children != nil {
			if children.Kind != yaml.SequenceNode {
				return fail("group %q: children must be a list of group names", name)
			}
			for _, c := range children.Content {
				if c.Tag != "!!str" {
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
				// %v, not %w: the hosts are in by now, so this mustn't read
				// as a file that didn't start and fall back to INI.
				return fmt.Errorf("%v", err)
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
		def := map[string]string{}
		for k, v := range mapping(vars) {
			inv.hostVars[h][k] = scalar(v)
			def[k] = valueText(v)
		}
		inv.defs = append(inv.defs, def)
	}
	return nil
}

// scriptJSON parses what an inventory script printed, which must be a JSON
// object, into a yaml.Node tree for the readers that share it. It decodes
// with encoding/json, not yaml.v3, which refuses JSON's \/ escape and
// surrogate pairs. Objects keep their key order, and a repeated key keeps
// its first place and its last value, as Python's json does.
func scriptJSON(out []byte) (*yaml.Node, error) {
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	root, err := jsonNode(dec)
	if err == nil {
		if _, err = dec.Token(); err != io.EOF {
			err = errors.New("more after the first JSON value")
		} else {
			err = nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("it didn't print JSON: %w", err)
	}
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("it printed JSON, but not an object")
	}
	return root, vet(root)
}

// jsonNode decodes the next JSON value from dec as a yaml.Node.
func jsonNode(dec *json.Decoder) (*yaml.Node, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		if t == '[' {
			n := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			for dec.More() {
				c, err := jsonNode(dec)
				if err != nil {
					return nil, err
				}
				n.Content = append(n.Content, c)
			}
			_, err = dec.Token()
			return n, err
		}
		n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		at := map[string]int{}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return nil, err
			}
			v, err := jsonNode(dec)
			if err != nil {
				return nil, err
			}
			key := k.(string) // the decoder only gives a string here
			if i, ok := at[key]; ok {
				n.Content[i+1] = v
				continue
			}
			at[key] = len(n.Content)
			n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, v)
		}
		_, err = dec.Token()
		return n, err
	case string:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: t}, nil
	case json.Number:
		tag := "!!int"
		if strings.ContainsAny(t.String(), ".eE") {
			tag = "!!float"
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: t.String()}, nil
	case bool:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(t)}, nil
	default: // nil
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null"}, nil
	}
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
	// A timeout ends what the script started too, and a child it leaves
	// with its output open, such as an ssh ControlMaster, holds the read up
	// for a second at most.
	ssh.KillTreeOnCancel(cmd)
	stdout, stderr := &cappedBuffer{max: maxScriptOutput}, &cappedBuffer{max: maxScriptStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err = cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState.Success() {
		err = nil // the script itself finished well; keep what it printed
	}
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
