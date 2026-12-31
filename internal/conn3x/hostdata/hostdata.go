// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

// Package hostdata reads layered host data, as Puppet's Hiera does: YAML
// files in a directory, named by a hierarchy such as hosts/{host}.yaml,
// then groups/{group}.yaml, then common.yaml, where a key's value comes
// from the first layer that sets it. So a value is set once for everyone
// and overridden per environment, group or host.
package hostdata

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	yaml "github.com/zclconf/go-cty-yaml"
	"github.com/zclconf/go-cty/cty"
	gyaml "gopkg.in/yaml.v3"
)

// HierarchyFile names the layers, highest priority first.
const HierarchyFile = "hierarchy.yaml"

// placeholder is {name} in a layer's path.
var placeholder = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// safeValue is what a variable may be when it lands in a path.
var safeValue = regexp.MustCompile(`^[A-Za-z0-9_.@-]+$`)

// Result is the merged data, and for each key the file it came from, or
// for a merged key the files, highest priority first, joined by ", ".
type Result struct {
	Values map[string]cty.Value
	From   map[string]string
}

// Load reads dir's hierarchy, fills each layer's placeholders from vars, and
// merges the layers' top-level keys, first layer first. A variable with
// several values, such as a host's groups, makes one layer per value, in
// order. A layer whose file doesn't exist is skipped; a layer that names a
// variable vars doesn't have is an error, since a typo would otherwise
// quietly skip it.
func Load(dir string, vars map[string][]string) (Result, error) {
	return load(dir, vars, nil)
}

// LoadDecrypting is Load for an ephemeral reader: a SOPS layer, which Load
// refuses, is decrypted with decrypt, and its values, strings with nested
// keys joined by dots, take their place in the hierarchy like any other.
func LoadDecrypting(dir string, vars map[string][]string, decrypt func(path string) (map[string]string, error)) (Result, error) {
	return load(dir, vars, decrypt)
}

func load(dir string, vars map[string][]string, decrypt func(string) (map[string]string, error)) (Result, error) {
	b, err := os.ReadFile(filepath.Join(dir, HierarchyFile))
	if err != nil {
		return Result{}, fmt.Errorf("reading %s: %w; it lists the layers, such as hosts/{host}.yaml and common.yaml", HierarchyFile, err)
	}
	var h struct {
		Hierarchy []string `yaml:"hierarchy"`
	}
	if err := gyaml.Unmarshal(b, &h); err != nil || len(h.Hierarchy) == 0 {
		return Result{}, fmt.Errorf("%s must hold a hierarchy: list of layer paths, highest priority first; in a [ ] list, quote paths that hold {placeholders}, or YAML reads the braces as a mapping", HierarchyFile)
	}
	for k, vs := range vars {
		for _, v := range vs {
			if !safeValue.MatchString(v) || v == "." || v == ".." {
				// . and .. would name another directory's file, which Puppet
				// reads where a mapped item is one, and the layer doesn't.
				return Result{}, fmt.Errorf("variable %s is %q; values that name a layer's file are letters, digits and _ . @ - only, and not . or ..", k, v)
			}
		}
	}
	var layers []layer
	for _, pattern := range h.Hierarchy {
		paths, err := expand(pattern, vars)
		if err != nil {
			return Result{}, err
		}
		for _, rel := range paths {
			if !filepath.IsLocal(rel) {
				return Result{}, fmt.Errorf("layer %q leaves the data directory", pattern)
			}
			values, err := readLayer(filepath.Join(dir, rel), decrypt)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return Result{}, fmt.Errorf("%s: %w", rel, err)
			}
			layers = append(layers, layer{filepath.ToSlash(rel), values})
		}
	}
	return merge(layers)
}

// layer is one file's top-level keys.
type layer struct {
	file   string
	values map[string]cty.Value
}

// merge takes each key from the first layer that sets it, Hiera's default,
// unless a layer's lookup_options asks for another merge, as Hiera's does:
// unique combines lists and single values into one list, highest priority
// first, without duplicates; hash combines maps, the higher-priority layer
// winning a key; deep merges maps all the way down, combining lists, lowest
// priority first, without duplicates. A key's setting comes from the highest-priority layer
// that has one. lookup_options itself isn't returned (#1638).
func merge(layers []layer) (Result, error) {
	strategy, setIn := map[string]string{}, map[string]string{}
	for _, l := range layers {
		opts, ok := l.values["lookup_options"]
		if !ok {
			continue
		}
		if !opts.Type().IsObjectType() && !opts.Type().IsMapType() {
			return Result{}, fmt.Errorf("%s: lookup_options must map key names to { merge: ... }", l.file)
		}
		for k, o := range opts.AsValueMap() {
			if _, done := strategy[k]; done {
				continue
			}
			m, err := mergeOf(o)
			if err != nil {
				return Result{}, fmt.Errorf("%s: lookup_options for %s: %w", l.file, k, err)
			}
			strategy[k], setIn[k] = m, l.file
		}
	}
	res := Result{Values: map[string]cty.Value{}, From: map[string]string{}}
	for _, l := range layers {
		for k := range l.values {
			if _, done := res.Values[k]; done || k == "lookup_options" {
				continue
			}
			v, from, err := mergeKey(k, strategy[k], setIn[k], layers)
			if err != nil {
				return Result{}, err
			}
			res.Values[k], res.From[k] = v, from
		}
	}
	return res, nil
}

// mergeOf reads one key's lookup_options: { merge: NAME }, where NAME is
// first, unique, hash or deep, or { merge: { strategy: NAME } }. deep's
// options, such as knockout_prefix, aren't supported, so they're refused
// rather than ignored.
func mergeOf(o cty.Value) (string, error) {
	if !o.Type().IsObjectType() && !o.Type().IsMapType() {
		return "", errors.New("must be a mapping with merge")
	}
	m, ok := o.AsValueMap()["merge"]
	if ok && (m.Type().IsObjectType() || m.Type().IsMapType()) {
		long := m.AsValueMap()
		for opt := range long {
			if opt != "strategy" {
				return "", fmt.Errorf("merge option %s isn't supported; only strategy is", opt)
			}
		}
		m, ok = long["strategy"]
	}
	if !ok || m.Type() != cty.String || m.IsNull() {
		return "", errors.New("must set merge to first, unique, hash or deep")
	}
	switch name := m.AsString(); name {
	case "first", "unique", "hash", "deep":
		return name, nil
	default:
		return "", fmt.Errorf("merge %q isn't first, unique, hash or deep", name)
	}
}

// deepMerge merges higher over lower as Puppet's deep merge does: maps key
// by key, all the way down; lists combined, lower's items first, then
// higher's that lower doesn't have, not flattened; anything else, or two
// values of different kinds, the higher one.
func deepMerge(lower, higher cty.Value) cty.Value {
	switch {
	case lower.IsNull():
		return higher
	case higher.IsNull():
		return lower
	case isMap(lower) && isMap(higher):
		out := lower.AsValueMap()
		if out == nil {
			out = map[string]cty.Value{}
		}
		for k, v := range higher.AsValueMap() {
			if l, ok := out[k]; ok {
				v = deepMerge(l, v)
			}
			out[k] = v
		}
		return cty.ObjectVal(out)
	case isList(lower) && isList(higher):
		out := lower.AsValueSlice()
		for _, v := range higher.AsValueSlice() {
			if !slices.ContainsFunc(out, v.RawEquals) {
				out = append(out, v)
			}
		}
		if len(out) == 0 {
			return cty.EmptyTupleVal
		}
		return cty.TupleVal(out)
	}
	return higher
}

func isMap(v cty.Value) bool { return v.Type().IsObjectType() || v.Type().IsMapType() }

func isList(v cty.Value) bool {
	return v.Type().IsTupleType() || v.Type().IsListType() || v.Type().IsSetType()
}

// mergeKey is key k across the layers that set it, by strategy, which
// optsFile set, and the files the result came from.
func mergeKey(k, strategy, optsFile string, layers []layer) (cty.Value, string, error) {
	var set []layer // the layers that set k, highest priority first
	for _, l := range layers {
		if _, ok := l.values[k]; ok {
			set = append(set, l)
		}
	}
	if strategy == "" || strategy == "first" {
		return set[0].values[k], set[0].file, nil
	}
	files := make([]string, len(set))
	for i, l := range set {
		files[i] = l.file
	}
	from := strings.Join(files, ", ")
	switch strategy {
	case "unique":
		var out []cty.Value
		var add func(v cty.Value, file string) error
		add = func(v cty.Value, file string) error {
			ty := v.Type()
			switch {
			case v.IsNull(): // key: with no value adds nothing
			case ty.IsObjectType() || ty.IsMapType():
				return fmt.Errorf("%s: lookup_options in %s merges %s with unique, which takes lists and single values, but this layer sets it to a map", file, optsFile, k)
			case ty.IsTupleType() || ty.IsListType() || ty.IsSetType():
				for _, e := range v.AsValueSlice() {
					if err := add(e, file); err != nil {
						return err
					}
				}
			case !slices.ContainsFunc(out, v.RawEquals):
				out = append(out, v)
			}
			return nil
		}
		for _, l := range set {
			if err := add(l.values[k], l.file); err != nil {
				return cty.NilVal, "", err
			}
		}
		if len(out) == 0 {
			return cty.EmptyTupleVal, from, nil
		}
		return cty.TupleVal(out), from, nil
	case "deep":
		out := cty.NullVal(cty.DynamicPseudoType)
		for i := len(set) - 1; i >= 0; i-- { // lowest priority first
			out = deepMerge(out, set[i].values[k])
		}
		return out, from, nil
	default: // hash
		out := map[string]cty.Value{}
		for i := len(set) - 1; i >= 0; i-- { // lowest priority first, so higher wins
			v := set[i].values[k]
			if v.IsNull() {
				continue
			}
			if !v.Type().IsObjectType() && !v.Type().IsMapType() {
				return cty.NilVal, "", fmt.Errorf("%s: lookup_options in %s merges %s with hash, which takes maps, but this layer sets it to a %s", set[i].file, optsFile, k, v.Type().FriendlyName())
			}
			for kk, vv := range v.AsValueMap() {
				out[kk] = vv
			}
		}
		return cty.ObjectVal(out), from, nil
	}
}

// expand fills a layer's placeholders: one path per combination of values.
func expand(pattern string, vars map[string][]string) ([]string, error) {
	paths := []string{pattern}
	for _, m := range placeholder.FindAllStringSubmatch(pattern, -1) {
		vs, ok := vars[m[1]]
		if !ok {
			return nil, fmt.Errorf("layer %q names {%s}, which vars doesn't set", pattern, m[1])
		}
		var next []string
		for _, p := range paths {
			for _, v := range vs {
				next = append(next, strings.ReplaceAll(p, m[0], v))
			}
		}
		paths = slices.Compact(next)
	}
	return paths, nil
}

// readLayer reads one YAML file of top-level keys.
func readLayer(path string, decrypt func(string) (map[string]string, error)) (map[string]cty.Value, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil, nil
	}
	ty, err := yaml.ImpliedType(b)
	if err != nil {
		return nil, err
	}
	v, err := yaml.Unmarshal(b, ty)
	if err != nil {
		return nil, err
	}
	if !v.Type().IsObjectType() && !v.Type().IsMapType() {
		return nil, errors.New("must be a mapping of keys to values at the top")
	}
	values := v.AsValueMap()
	if _, ok := values["sops"]; ok {
		if decrypt == nil {
			return nil, errors.New("is encrypted with SOPS; read the hierarchy with ephemeral \"conn3x_hostdata\" instead, so its values stay out of state")
		}
		plain, err := decrypt(path)
		if err != nil {
			return nil, err
		}
		values = make(map[string]cty.Value, len(plain))
		for k, s := range plain {
			values[k] = cty.StringVal(s)
		}
	}
	return values, nil
}
