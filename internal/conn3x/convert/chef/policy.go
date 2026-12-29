// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package chef

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
)

// What Cinc 19.4.46 did with the locks in testdata/policyfiles, run as a
// Chef Infra Server serves a policy, in testdata/policy.cinc.json, is
// behind how a policy converts here:
//
//   - The lock's run_list runs as it is, a recipe listed twice once; -n
//     runs a named run list in its place, and one the lock doesn't have
//     fails the run.
//   - Only recipe[NAME] runs: a role in the run list fails the run, and
//     so does a recipe of a cookbook cookbook_locks doesn't hold.
//   - default_attributes and override_attributes are the role levels, as
//     a role's are: over the cookbook's default and override, under
//     force_override, and arrays become their union.
//   - The policy group's key, where it's a hash, is merged over the rest
//     of its level with arrays replaced, and stays readable under its
//     own name; where it isn't a hash, nothing is merged.
//   - The environment is the policy group, and -E fails the run.
//   - node['policy_group'] and node['policy_name'] are the group and the
//     lock's name, over any level a cookbook sets. policy_revision is
//     set too, and left for review here.

// policyKeys are the keys of a Policyfile.lock.json, as chef install
// writes one.
var policyKeys = set("revision_id", "name", "run_list", "named_run_lists", "included_policy_locks", "cookbook_locks", "default_attributes", "override_attributes", "solution_dependencies")

// policy is a Policyfile.lock.json, read for one policy group.
type policy struct {
	name      string
	group     string
	n         *node
	locks     map[string]string // each cookbook's source in the chef-repo, or ""
	versions  map[string]any    // each cookbook's locked version
	def, over map[string]any
}

// ConvertPolicy converts the policy in lock, a Policyfile.lock.json, or
// the lock beside a Policyfile.rb, for the policy group group, into one
// circuit whose hosts are a variable, as convertRepo converts a run list
// of the chef-repo dir. named, when set, is the named run list to run in
// place of the lock's run_list. A cookbook the lock gives a path source
// is read from there, which must be in dir, and any other from path.
func ConvertPolicy(dir, lock, named, group string, path []string) (convert.Result, error) {
	p, err := readPolicy(dir, lock, named, group)
	if err != nil {
		return convert.Result{Unit: "resource", NotesOnce: true}, err
	}
	return convertRepo(dir, "", "", "", path, p)
}

// readPolicy reads lock for convertRepo. A lock is someone else's data:
// it's bounded as a node's JSON is, and the converter reads no cookbook
// source outside dir.
func readPolicy(dir, lock, named, group string) (*policy, error) {
	rb := strings.HasSuffix(lock, ".rb")
	if rb {
		// A Policyfile.rb that isn't there is an error, as a lock is.
		if _, err := os.Stat(lock); err != nil {
			return nil, err
		}
		lock = strings.TrimSuffix(lock, ".rb") + ".lock.json"
	}
	p := &policy{name: strings.TrimSuffix(filepath.Base(lock), ".lock.json"), group: group, n: &node{rel: lock, env: "_default"}}
	// Stat first: opening a FIFO could block.
	if st, err := os.Stat(filepath.Dir(lock)); err != nil || !st.IsDir() {
		return nil, bad(filepath.Dir(lock), "isn't a directory the converter reads a lock from")
	}
	root, err := os.OpenRoot(filepath.Dir(lock))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	src, err := (&conv{}).readFile(&book{dir: filepath.Dir(lock), root: root, max: maxNode}, filepath.Base(lock))
	if rb && errors.Is(err, os.ErrNotExist) {
		p.n.why = "is a Policyfile.rb with no lock beside it, and the converter reads the lock, not the Ruby; run chef install, or cinc install, then convert again"
		return p, nil
	} else if err != nil {
		return nil, err
	}
	m, why := fromJSON(src)
	if why != "" {
		return nil, bad(lock, why)
	}
	p.name, _ = m["name"].(string)
	if !hostName.MatchString(p.name) {
		return nil, bad(lock, "has no name, or one the converter doesn't take")
	}
	rl := m["run_list"]
	if named != "" {
		nrl, _ := m["named_run_lists"].(map[string]any)
		if rl = nrl[named]; rl == nil {
			return nil, bad(lock, "has no named run list "+quote(named)+", so Chef fails the run")
		}
	}
	list, ok := strList(rl)
	if !ok || rl == nil {
		return nil, bad(lock, "has no run list, or one that isn't a list of text, so Chef fails the run")
	}
	p.n.list = list
	for _, k := range sortedKeys(m) {
		if !policyKeys[k] && p.n.why == "" {
			p.n.why = "has " + quote(k) + ", which the converter doesn't read"
		}
	}
	if l, _ := m["included_policy_locks"].([]any); len(l) > 0 {
		p.n.why = "includes other policies, with include_policy, which the converter doesn't follow"
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	at, err := filepath.Abs(filepath.Dir(lock))
	if err != nil {
		return nil, err
	}
	cls, ok := m["cookbook_locks"].(map[string]any)
	if !ok {
		return nil, bad(lock, "has no cookbook_locks, so Chef fails the run")
	}
	p.locks, p.versions = map[string]string{}, map[string]any{}
	for _, cb := range sortedKeys(cls) {
		l, _ := cls[cb].(map[string]any)
		v, isText := l["version"].(string)
		s, isPath := l["source"].(string)
		if !isText || !cookbookName.MatchString(cb) || l["source"] != nil && !isPath {
			return nil, bad(lock, "locks the cookbook "+quote(cb)+" with no version, or a source that isn't a path")
		}
		p.versions[cb] = v
		if isPath {
			if !filepath.IsAbs(s) {
				s = filepath.Join(at, s)
			}
			rel, err := filepath.Rel(abs, s)
			if err != nil || !filepath.IsLocal(rel) {
				return nil, bad(lock, "gives the cookbook "+cb+" a source outside "+dir+", which the converter doesn't read")
			}
			p.locks[cb] = rel
		} else {
			p.locks[cb] = ""
		}
	}
	var lv [2]map[string]any
	for i, k := range [2]string{"default_attributes", "override_attributes"} {
		a, ok := m[k].(map[string]any)
		if !ok && m[k] != nil {
			return nil, bad(lock, "has "+k+" that isn't a hash")
		}
		// Chef hoists the group's key over the rest, arrays replaced.
		if h, isMap := a[group].(map[string]any); isMap {
			a = mergeIn(a, h, false)
		}
		lv[i] = a
	}
	p.def, p.over = lv[0], lv[1]
	return p, nil
}

// bad is the error that what says why.
func bad(what, why string) error { return errors.New(what + " " + why) }
