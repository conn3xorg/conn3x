// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"golang.org/x/text/unicode/norm"
	"gopkg.in/yaml.v3"
)

// pillarDir is the hostdata directory beside the circuit: hierarchy.yaml
// and one hosts/{host}.yaml for each minion, holding its whole pillar.
const pillarDir = "pillar"

// pillarOf is one minion's pillar, as Salt 3008.6 compiles it.
type pillarOf struct {
	sls     []string       // the pillar SLS files its pillar top matches give it, in order
	data    map[string]any // nil when the converter can't compile it
	why     []string       // why it can't
	secrets []string       // the keys left out of its hostdata file, as a:b
}

// pfile is one pillar SLS file, read.
type pfile struct {
	rel  string
	own  map[string]any // its keys but include; nil when it renders to nothing
	inc  []string
	why  string
	line int
}

type pillars struct {
	dir   string
	files map[string]*pfile
	of    map[string]*pillarOf // by minion ID
}

// secretish says whether a pillar key name may hold a secret. Salt marks
// none: it masks all pillar output alike (salt/utils/secret.py), so the
// name is one of the two signs, with the value (secretValue). Wider than
// convert ansible's secretKey: a key left out wrongly only sends a state
// to review. The name is read as words, split at anything but a letter
// and where camel case starts one, as in apiKey or APIKey.
func secretish(k string) bool {
	k = norm.NFKC.String(k)
	if secretPart.MatchString(k) {
		return true
	}
	words := nameWords(k)
	// A name ending in sock, path, dir or file says where something is,
	// such as SSH_AUTH_SOCK or tls_cert_file; its value is checked alone.
	if n := len(words); n > 1 && placeWord[words[n-1]] {
		return false
	}
	for _, w := range words {
		if secretWord[w] || secretWord[strings.TrimSuffix(w, "s")] || secretWord[strings.TrimSuffix(w, "es")] {
			return true
		}
		if plainWord[w] || plainWord[strings.TrimSuffix(w, "s")] {
			continue
		}
		for _, end := range []string{"key", "pass", "pwd", "pw"} {
			if strings.HasSuffix(w, end) || strings.HasSuffix(w, end+"s") {
				return true
			}
		}
	}
	return false
}

var (
	// secretPart is text that marks a secret anywhere in the name.
	secretPart = regexp.MustCompile(`(?i)password|passwd|passwort|passphrase|pswd|secret|token|credential|private|keyfile|keypair`)
	// secretWord is a whole word of the name that marks one.
	secretWord = map[string]bool{"auth": true, "cert": true, "pem": true, "dsn": true, "jwt": true, "bearer": true, "cookie": true, "session": true, "hash": true, "otp": true, "priv": true}
	// placeWord ends a name that says where something is, not what.
	placeWord = set("sock", "socket", "path", "dir", "file")
	// plainWord ends like apikey or dbpass but holds no secret.
	plainWord = map[string]bool{"monkey": true, "donkey": true, "turkey": true, "jockey": true, "hockey": true, "whiskey": true, "lackey": true, "flunkey": true, "malarkey": true, "hokey": true,
		"compass": true, "bypass": true, "overpass": true, "underpass": true, "surpass": true, "trespass": true, "encompass": true}
)

// nameWords splits a key name into lower-case words: runs of letters,
// split again where an upper-case letter follows a lower-case one, or
// starts a word after an acronym, as the K of APIKey does.
func nameWords(k string) []string {
	var out []string
	rs := []rune(k)
	start := -1
	for i, r := range rs {
		switch {
		case !unicode.IsLetter(r):
			if start >= 0 {
				out = append(out, strings.ToLower(string(rs[start:i])))
			}
			start = -1
			continue
		case start >= 0 && unicode.IsUpper(r) && (unicode.IsLower(rs[i-1]) || unicode.IsUpper(rs[i-1]) && i+1 < len(rs) && unicode.IsLower(rs[i+1])):
			out = append(out, strings.ToLower(string(rs[start:i])))
			start = i
		case start < 0:
			start = i
		}
	}
	if start >= 0 {
		out = append(out, strings.ToLower(string(rs[start:])))
	}
	return out
}

// secretValue is text that looks like a secret whatever its key is called:
// a private key in PEM, a URL with a password in it, a crypt(3) hash, or
// a token in a form a well-known service issues.
var secretValue = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY` +
	`|(?i:[a-z][a-z0-9+.-]*://[^/?#@\s:]*:[^/?#@\s]+@)` +
	`|\$(?:1|5|6|2[abxy]|apr1|y|gy|7|argon2(?:id|i|d))\$` +
	`|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}` +
	`|\bxox[abpr]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9_-]{20,}|\bglpat-[A-Za-z0-9_-]{20,}`)

// PillarPlainText is the line the hierarchy file and the help both say:
// the secrets the converter spots are only some.
const PillarPlainText = "The host data files under pillar/hosts hold every pillar value the converter didn't take for a secret, in plain text: check them before you commit them, and move any secret it missed to a SOPS-encrypted layer."

// hostID is a minion ID hostdata can name a file by (safeValue in
// internal/conn3x/hostdata), short enough that ID.yaml is a file name.
var hostID = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,250}$`)

// readPillar compiles each roster minion's pillar from the pillar_roots
// tree dir, as Salt 3008.6's Pillar.compile_pillar does with the master
// config's defaults (salt/pillar/__init__.py): the pillar top file's base
// targets matched as top.sls's are (top_matches), then each SLS rendered
// (render_pstate) and merged (render_pillar).
func (tp *top) readPillar(dir string) error {
	ptop := filepath.Join(dir, "top.sls")
	ps := &pillars{dir: dir, files: map[string]*pfile{}, of: map[string]*pillarOf{}}
	for _, m := range tp.minions {
		ps.of[m.id] = &pillarOf{}
	}
	doc, err := readYAML(ptop, true)
	var un unrendered
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("no top.sls in the pillar directory %s", dir)
	case errors.As(err, &un):
		tp.pillar = ps
		for _, p := range ps.of {
			p.why = append(p.why, "the pillar top file "+un.why)
		}
		tp.add(true, "pillar top.sls", ptop, 0, un.why+"; Salt renders it for each minion, and the converter doesn't guess what that gives, so no minion's pillar is written")
		return nil
	case err != nil:
		return err
	}
	tp.pillar = ps
	all := func(why string) {
		for _, p := range ps.of {
			p.why = append(p.why, why)
		}
	}
	var entries []*entry
	for i := 0; i+1 < len(doc.Content); i += 2 {
		k, v := doc.Content[i], doc.Content[i+1]
		if k.Value != "base" {
			tp.add(true, "pillar environment "+k.Value, ptop, k.Line, "is an environment other than base, whose pillar Salt merges in too, and the converter reads base only")
			all(fmt.Sprintf("the pillar top file has the environment %s, which the converter doesn't read", k.Value))
			continue
		}
		if v.Kind != yaml.MappingNode {
			return fmt.Errorf("%s line %d: base isn't a mapping of targets", ptop, v.Line)
		}
		for j := 0; j+1 < len(v.Content); j += 2 {
			e := readEntry(v.Content[j], v.Content[j+1], true)
			e.pillarTop = true
			entries = append(entries, e)
		}
	}
	for _, e := range entries {
		if e.why != "" {
			tp.add(true, "pillar target "+e.show, ptop, e.line, e.why)
			all(fmt.Sprintf("the pillar target %s (line %d of the pillar top file) stays for review", e.show, e.line))
			continue
		}
		var hits, whys []string
		for _, m := range tp.minions {
			p := ps.of[m.id]
			r, why := e.matches(m)
			if r == unknown && !slices.Contains(whys, why) {
				whys = append(whys, why)
			}
			switch r {
			case yes:
				hits = append(hits, m.id)
				for _, s := range e.sls {
					if !slices.Contains(p.sls, s) {
						p.sls = append(p.sls, s)
					}
				}
			case unknown:
				p.why = append(p.why, fmt.Sprintf("the pillar target %s (line %d of the pillar top file) %s", e.show, e.line, why))
			}
		}
		if len(whys) > 0 {
			tp.add(true, "pillar target "+e.show, ptop, e.line, strings.Join(whys, "; "))
		}
		if e.addr && len(hits) > 0 {
			tp.add(false, "pillar target "+e.show, ptop, e.line, "is matched on each minion's roster host only; Salt matches every address a minion has, such as a second interface's, so check no other minion has one in the range")
		}
		if e.grain && len(whys) == 0 {
			tp.add(false, "pillar target "+e.show, ptop, e.line, grainsNote(tp.grains))
		}
	}
	// IDs that only case tells apart name one file where case doesn't count,
	// as on macOS and Windows, so one minion's pillar would overwrite the
	// other's.
	folded := map[string][]string{}
	for _, m := range tp.minions {
		folded[strings.ToLower(m.id)] = append(folded[strings.ToLower(m.id)], m.id)
	}
	type compiled struct {
		data map[string]any
		why  string
	}
	cache := map[string]compiled{}
	for _, m := range tp.minions {
		p := ps.of[m.id]
		if !hostID.MatchString(m.id) || m.id == "." || m.id == ".." {
			p.why = append(p.why, "its ID can't name a host data file: only letters, digits and _ . @ - can, up to 250 of them")
		} else if ids := folded[strings.ToLower(m.id)]; len(ids) > 1 {
			p.why = append(p.why, fmt.Sprintf("its ID differs from %s only in case, and on a file system where case doesn't count their host data files would overwrite each other", listed(slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return id == m.id })...)))
		}
		if len(p.why) > 0 {
			continue
		}
		// Minions with the same matches share one compile: a deep include
		// tree compiled for each of many minions took most of a minute.
		key := strings.Join(p.sls, "\x00")
		c, ok := cache[key]
		if !ok {
			c.data, c.why = ps.compile(p.sls)
			cache[key] = c
		}
		if c.why != "" {
			p.why = append(p.why, c.why)
			continue
		}
		p.data = c.data
	}
	for _, s := range slices.Sorted(maps.Keys(ps.files)) {
		if f := ps.files[s]; f.why != "" {
			tp.add(true, "pillar SLS "+s, filepath.Join(dir, f.rel), f.line, f.why)
		}
	}
	return nil
}

// compile is render_pillar on one minion's matches: each SLS merged over
// the pillar so far, so a later match wins a key both set.
func (ps *pillars) compile(sls []string) (map[string]any, string) {
	pillar := map[string]any{}
	mods := map[string]map[string]any{}
	for _, s := range sls {
		st, why := ps.pstate(s, mods)
		if why != "" {
			return nil, why
		}
		pillar = mergeRecurse(pillar, st)
	}
	return pillar, ""
}

// pstate is render_pstate: the SLS's includes first, in order, then its own
// keys merged over them. An SLS rendered already for this minion, in mods,
// gives only its own keys, its include taken out.
func (ps *pillars) pstate(sls string, mods map[string]map[string]any) (map[string]any, string) {
	f := ps.read(sls)
	if f.why != "" {
		return nil, fmt.Sprintf("the pillar SLS %s %s", sls, f.why)
	}
	mods[sls] = f.own
	if f.own == nil {
		return nil, ""
	}
	var states []map[string]any
	for _, inc := range f.inc {
		n, done := mods[inc]
		if !done {
			var why string
			if n, why = ps.pstate(inc, mods); why != "" {
				return nil, why
			}
		}
		if len(n) > 0 {
			states = append(states, n)
		}
	}
	state := f.own
	if len(states) > 0 {
		state = states[0]
		for _, s := range append(states[1:], f.own) {
			state = mergeRecurse(state, s)
		}
	}
	return state, ""
}

// mergeRecurse is salt.utils.dictupdate.merge with the smart strategy, the
// jinja|yaml renderer and pillar_merge_lists False, the master defaults:
// merge_recurse, which is update on a copy of a: mappings merge key by
// key, all the way down; anything else, lists too, b's value replaces a's.
func mergeRecurse(a, b map[string]any) map[string]any {
	out := maps.Clone(a)
	for k, v := range b {
		am, aok := out[k].(map[string]any)
		bm, bok := v.(map[string]any)
		if aok && bok {
			v = mergeRecurse(am, bm)
		}
		out[k] = v
	}
	return out
}

// read reads a pillar SLS, once: only YAML converts, with include naming
// other SLS files in the tree.
func (ps *pillars) read(sls string) *pfile {
	if f := ps.files[sls]; f != nil {
		return f
	}
	f := &pfile{}
	ps.files[sls] = f
	rel, src, err := find(ps.dir, sls)
	var bad notRead
	switch {
	case errors.As(err, &bad):
		f.rel, f.why = bad.rel, bad.why
		return f
	case err != nil:
		f.rel, f.why = sls, "isn't in the pillar directory, and Salt gives the minion a pillar error"
		return f
	}
	f.rel = rel
	text := string(src)
	first, _, _ := strings.Cut(text, "\n")
	switch {
	case strings.HasPrefix(first, "#!") && strings.TrimSpace(first[2:]) != "yaml":
		f.why = "starts with the renderer line " + strings.TrimSpace(first) + ", and only YAML converts"
		return f
	case strings.Contains(text, "{%") || strings.Contains(text, "{{") || strings.Contains(text, "{#"):
		f.why = "has Jinja, which the converter doesn't render in pillar yet"
		return f
	}
	var doc, next yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(src))
	err = dec.Decode(&doc)
	if errors.Is(err, io.EOF) {
		return f
	}
	if err == nil {
		// Salt's loader takes one document and refuses a file with more.
		if err = dec.Decode(&next); errors.Is(err, io.EOF) {
			err = nil
		} else if err == nil {
			f.why = "has more than one YAML document, which Salt refuses"
			return f
		}
	}
	if err != nil {
		f.why = "isn't YAML the converter can read: " + err.Error()
		return f
	}
	if len(doc.Content) == 0 || doc.Content[0].Tag == "!!null" {
		return f
	}
	top := doc.Content[0]
	switch {
	case anchored(top):
		f.why = "uses YAML anchors or aliases, which the converter doesn't read yet"
		return f
	case top.Kind != yaml.MappingNode:
		f.why = "isn't a mapping of keys"
		return f
	case top.Tag != "!!map":
		f.why = fmt.Sprintf("is a mapping tagged %s, which Salt's YAML may read as something else", top.Tag)
		return f
	}
	own := map[string]any{}
	for i := 0; i+1 < len(top.Content); i += 2 {
		k, v := top.Content[i], top.Content[i+1]
		if k.Value == "include" && k.Tag == "!!str" {
			if f.why = f.includes(v); f.why != "" {
				f.line = v.Line
				return f
			}
			continue
		}
		key, val, why := pyEntry(k, v)
		if _, dup := own[key]; dup && why == "" {
			why = fmt.Sprintf("has the key %s twice", key)
		}
		if why != "" {
			f.why, f.line = why, k.Line
			return f
		}
		own[key] = val
	}
	// Salt's `if state:` skips an SLS that renders to {}.
	if len(own) > 0 || len(f.inc) > 0 {
		f.own = own
	}
	return f
}

func (f *pfile) includes(v *yaml.Node) string {
	if v.Kind != yaml.SequenceNode {
		return "has an include that isn't a list"
	}
	for _, n := range v.Content {
		s, ok := text1(n)
		switch {
		case !ok:
			return fmt.Sprintf("includes %s, with defaults or key, or in a form the converter doesn't read yet", show(n))
		case strings.HasPrefix(s, "."):
			return fmt.Sprintf("includes %s relative to itself, which Salt matches both from the top of the tree and from beside the file, and the converter doesn't yet", s)
		case strings.ContainsAny(s, "*?["):
			return fmt.Sprintf("includes by the pattern %s, which the converter doesn't match yet", s)
		case !slsName.MatchString(s):
			return fmt.Sprintf("includes %q, which isn't an SLS name", s)
		}
		f.inc = append(f.inc, s)
	}
	return ""
}

var (
	plainInt   = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)$`)
	plainFloat = regexp.MustCompile(`^-?[0-9]+\.[0-9]+$`)
)

// pyEntry reads one key and value as Salt's YAML loader does, or says why
// the converter can't be sure it reads it the same.
func pyEntry(k, v *yaml.Node) (string, any, string) {
	key, ok := text1(k)
	if !ok {
		return "", nil, fmt.Sprintf("has the key %s, which Salt's YAML reads as something other than text", show(k))
	}
	val, why := pyValue(v)
	if why != "" {
		return "", nil, fmt.Sprintf("has %s under %s (line %d)", why, key, v.Line)
	}
	return key, val, ""
}

// pyValue reads n the way both YAML 1.1, Salt's, and the converter's YAML
// 1.2 do: text, whole numbers, decimals, booleans, null, lists and
// mappings. Anything the two could read apart is a reason.
func pyValue(n *yaml.Node) (any, string) {
	switch n.Kind {
	case yaml.MappingNode, yaml.SequenceNode:
		// !!set, !!omap, !!pairs, !!python/... and the like.
		if tag := map[yaml.Kind]string{yaml.MappingNode: "!!map", yaml.SequenceNode: "!!seq"}[n.Kind]; n.Tag != tag {
			return nil, fmt.Sprintf("a value tagged %s, which Salt's YAML may read as something else (line %d)", n.Tag, n.Line)
		}
	}
	switch n.Kind {
	case yaml.MappingNode:
		out := map[string]any{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v, why := pyEntry(n.Content[i], n.Content[i+1])
			if why == "" {
				if _, dup := out[k]; dup {
					why = fmt.Sprintf("the key %s twice", k)
				}
			}
			if why != "" {
				return nil, why
			}
			out[k] = v
		}
		return out, ""
	case yaml.SequenceNode:
		out := []any{}
		for _, e := range n.Content {
			v, why := pyValue(e)
			if why != "" {
				return nil, why
			}
			out = append(out, v)
		}
		return out, ""
	case yaml.ScalarNode:
		switch {
		case n.Tag == "!!null":
			return nil, ""
		case n.Tag == "!!bool":
			if b, ok := boolOf(n); ok {
				return b, ""
			}
		case n.Tag == "!!int" && plainInt.MatchString(n.Value):
			if i, err := strconv.ParseInt(n.Value, 10, 64); err == nil {
				return i, ""
			}
		case n.Tag == "!!float" && plainFloat.MatchString(n.Value):
			if f, err := strconv.ParseFloat(n.Value, 64); err == nil {
				return f, ""
			}
		default:
			if s, ok := text1(n); ok {
				return s, ""
			}
		}
	}
	return nil, fmt.Sprintf("a value Salt's YAML may read differently (line %d); quote it if it's text", n.Line)
}

// withoutSecrets copies v with every mapping key that looks like a secret,
// or holds text that does, left out, and lists their paths in left. ok is
// false for text that looks like a secret, or a list that holds some: the
// mapping it's in leaves out the whole of it, as a list can't lose an item
// without the ones after it moving.
func withoutSecrets(v any, path string, left *[]string) (out any, ok bool) {
	switch x := v.(type) {
	case map[string]any:
		m := map[string]any{}
		for _, k := range slices.Sorted(maps.Keys(x)) {
			p := k
			if path != "" {
				p = path + ":" + k
			}
			if secretish(k) {
				*left = append(*left, p)
				continue
			}
			v, ok := withoutSecrets(x[k], p, left)
			if !ok {
				*left = append(*left, p)
				continue
			}
			m[k] = v
		}
		return m, true
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			if l[i], ok = withoutSecrets(e, fmt.Sprintf("%s:%d", path, i), left); !ok {
				return nil, false
			}
		}
		return l, true
	case string:
		return x, !secretValue.MatchString(x)
	}
	return v, true
}

// hostdataYAML writes v as YAML that hostdata reads back as the same
// values: text always double-quoted, so no plain scalar is read as another
// type.
func hostdataYAML(v any) *yaml.Node {
	switch x := v.(type) {
	case map[string]any:
		n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, k := range slices.Sorted(maps.Keys(x)) {
			n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: k}, hostdataYAML(x[k]))
		}
		if len(n.Content) == 0 {
			n.Style = yaml.FlowStyle
		}
		return n
	case []any:
		n := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, e := range x {
			n.Content = append(n.Content, hostdataYAML(e))
		}
		if len(n.Content) == 0 {
			n.Style = yaml.FlowStyle
		}
		return n
	case string:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Style: yaml.DoubleQuotedStyle, Value: x}
	case bool:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(x)}
	case int64:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.FormatInt(x, 10)}
	case float64:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!float", Value: strconv.FormatFloat(x, 'f', -1, 64)}
	}
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}
}

// writePillar puts each minion's pillar in the result as host data, and
// says what's left out and why.
func (tp *top) writePillar() error {
	if tp.pillar == nil {
		return nil
	}
	if tp.res.Files == nil {
		tp.res.Files = map[string][]byte{}
	}
	tp.res.Files[pillarDir+"/hierarchy.yaml"] = []byte("# Each Salt minion's pillar, as Salt compiles it, by minion ID.\n# " + PillarPlainText + "\nhierarchy:\n  - \"hosts/{host}.yaml\"\n")
	tp.add(false, "host data", pillarDir+"/hosts", 0, "holds every pillar value the converter didn't take for a secret, in plain text; check it before you commit it, and move any secret it missed to a SOPS-encrypted layer")
	for _, m := range tp.minions {
		p := tp.pillar.of[m.id]
		file := pillarDir + "/hosts/" + m.id + ".yaml"
		if p.data == nil {
			tp.add(false, "minion "+m.id, tp.roster, m.line, fmt.Sprintf("has a pillar the converter can't compile, as %s; %s isn't written, and its states that read pillar stay for review", strings.Join(p.why, "; "), file))
			continue
		}
		d, _ := withoutSecrets(p.data, "", &p.secrets)
		data := d.(map[string]any)
		if len(p.secrets) > 0 {
			what, it := "key "+p.secrets[0]+", which looks like a secret, so it's", "it"
			if len(p.secrets) > 1 {
				what, it = "keys "+listed(p.secrets...)+", which look like secrets, so they're", "them"
			}
			tp.add(false, "minion "+m.id, tp.roster, m.line, fmt.Sprintf("has the pillar %s left out of %s; put %s in a SOPS-encrypted layer and read %s through the ephemeral conn3x_hostdata into a write-only argument", what, file, it, it))
		}
		var b bytes.Buffer
		enc := yaml.NewEncoder(&b)
		enc.SetIndent(2)
		if err := enc.Encode(hostdataYAML(data)); err != nil {
			return err
		}
		tp.res.Files[file] = b.Bytes()
	}
	return nil
}

// pillarView is what a circuit's states can read of pillar: its minions,
// and their pillars. of is nil without -pillar.
type pillarView struct {
	hosts []string
	of    map[string]*pillarOf
}

// pref is a print of pillar the converter can read: pillar['a']['b'],
// pillar.get('k', d), which looks up k itself, colons and all, or
// salt['pillar.get']('a:b', d), which walks a:b by its colons.
type pref struct {
	expr      string   // as written, between {{ and }}
	kind      byte     // '[' for a subscript, 'g' for pillar.get, 's' for salt['pillar.get']
	path      []string // the keys it walks
	def       *string  // the default; nil for none
	line, col int      // where the value it prints is, in the SLS
	hcl       string   // what the step reads instead, once settled
}

const jstr = `'[^'\\]*'|"[^"\\]*"`

var (
	pillarSub = regexp.MustCompile(`^pillar((?:\[(?:` + jstr + `)\])+)$`)
	pillarKey = regexp.MustCompile(`\[(` + jstr + `)\]`)
	pillarGet = regexp.MustCompile(`^pillar\.get\(\s*(` + jstr + `)\s*(?:,\s*(` + jstr + `)\s*)?\)$`)
	saltGet   = regexp.MustCompile(`^salt\[\s*(?:'pillar\.get'|"pillar\.get")\s*\]\(\s*(` + jstr + `)\s*(?:,\s*(` + jstr + `)\s*)?\)$`)
	// maskPrefix starts each placeholder; random per run, so no text in a
	// state tree can be taken for one.
	maskPrefix = "C3XPILLAR" + rand.Text() + "P"
)

// readRef reads a Jinja print's expression as a pillar read, or nil.
func readRef(expr string) *pref {
	unq := func(s string) string { return s[1 : len(s)-1] }
	if m := pillarSub.FindStringSubmatch(expr); m != nil {
		r := &pref{expr: expr, kind: '['}
		for _, k := range pillarKey.FindAllStringSubmatch(m[1], -1) {
			r.path = append(r.path, unq(k[1]))
		}
		return r
	}
	for kind, re := range map[byte]*regexp.Regexp{'g': pillarGet, 's': saltGet} {
		m := re.FindStringSubmatch(expr)
		if m == nil {
			continue
		}
		r := &pref{expr: expr, kind: kind, path: []string{unq(m[1])}}
		if kind == 's' {
			r.path = strings.Split(unq(m[1]), ":")
		}
		if m[2] != "" {
			d := unq(m[2])
			r.def = &d
		}
		return r
	}
	return nil
}

// lookup is the value r reads from p, and whether p sets it. pillar.get
// is dict.get on the top-level key; salt['pillar.get'] walks with
// traverse_dict_and_list, which gives the default for a key that isn't
// there or a value that isn't a mapping. A list on the way stays for
// review: that function also searches the mappings inside one.
func (r *pref) lookup(p map[string]any) (any, bool, string) {
	var v any = p
	for _, k := range r.path {
		switch x := v.(type) {
		case map[string]any:
			var ok bool
			if v, ok = x[k]; !ok {
				return nil, false, ""
			}
		case []any:
			return nil, false, "walks into a list, which salt['pillar.get'] searches in a way the converter doesn't yet"
		default:
			return nil, false, ""
		}
	}
	return v, true, ""
}

// pillarValue settles what a step reads for r on the circuit's minions: a
// host data reference, or the default when no minion sets the key. fits
// says whether Salt reads a value's text, printed where r is, as that text.
// A reason never shows a value, which could be a secret.
func (t *tree) pillarValue(r *pref, fits func(string) bool) (string, string) {
	what := fmt.Sprintf("prints pillar ({{ %s }})", r.expr)
	if t.pv == nil || t.pv.of == nil {
		return "", what + ", which converts only from top.sls with -roster and -pillar"
	}
	secret := func(what string) string {
		return fmt.Sprintf("%s, which the converter keeps out of host data and plans; read it from a SOPS-encrypted layer through the ephemeral conn3x_hostdata into a write-only argument", what)
	}
	for _, k := range r.path {
		if secretish(k) {
			return "", secret(what + ", a key that looks like a secret")
		}
	}
	var have, unset []string
	for _, h := range t.pv.hosts {
		// One without the key, or with text on the way, gets the default.
		p := t.pv.of[h]
		if p == nil || p.data == nil {
			return "", fmt.Sprintf("%s, and minion %s's pillar isn't converted (see the top of the file)", what, h)
		}
		v, found, why := r.lookup(p.data)
		switch {
		case why != "":
			return "", what + ", which " + why
		case found:
			have = append(have, h)
		case r.kind == '[':
			return "", fmt.Sprintf("%s, which minion %s's pillar doesn't set, so Salt fails to render it there", what, h)
		case r.def != nil:
			v = *r.def
			unset = append(unset, h)
		case r.kind == 's':
			// pillar.get's default, pillar_raise_on_missing being unset.
			v = ""
			unset = append(unset, h)
		default:
			v = nil
			unset = append(unset, h)
		}
		s, ok := v.(string)
		switch {
		case found && ok && secretValue.MatchString(s):
			return "", secret(fmt.Sprintf("%s, whose value on minion %s looks like a secret", what, h))
		case !ok:
			return "", fmt.Sprintf("%s, which isn't text on minion %s, and Jinja prints that the Python way", what, h)
		case !fits(s):
			return "", fmt.Sprintf("%s, whose value on minion %s Salt wouldn't read back as the same text there", what, h)
		}
	}
	d := ""
	if r.def != nil {
		d = *r.def
	}
	def := string(hclwrite.TokensForValue(cty.StringVal(d)).Bytes())
	if len(have) == 0 {
		return def, ""
	}
	expr := `provider::conn3x::hostdata("${path.module}/` + pillarDir + `", { host = each.key }).values`
	for _, k := range r.path {
		expr += "[" + string(hclwrite.TokensForValue(cty.StringVal(k)).Bytes()) + "]"
	}
	if len(unset) > 0 {
		// Only the minions without the key get the default: on the others
		// the value is text, checked above, so try fails on nothing else.
		expr = "try(" + expr + ", " + def + ")"
	}
	return expr, ""
}

// pillarPrint reads the print {{ expr }} in an SLS: a pillar read becomes a
// placeholder YAML reads as plain text, to settle once the SLS is parsed.
func (t *tree) pillarPrint(expr string) string {
	r := readRef(expr)
	if r == nil {
		return ""
	}
	if t.refs == nil {
		t.refs = map[string]*pref{}
	}
	ph := fmt.Sprintf("%s%dX", maskPrefix, len(t.refs))
	t.refs[ph] = r
	return ph
}

// unmask writes each placeholder in s back as the print it stands for.
func (t *tree) unmask(s string) string {
	if !strings.Contains(s, maskPrefix) {
		return s
	}
	for ph, r := range t.refs {
		s = strings.ReplaceAll(s, ph, "{{ "+r.expr+" }}")
	}
	return s
}

// settlePillar checks each pillar print in an SLS is a whole YAML value,
// and settles what each reads; text is the SLS as YAML reads it, with the
// placeholders, and top its parse.
func (t *tree) settlePillar(text string, top *yaml.Node) string {
	var phs []string
	for ph := range t.refs {
		if strings.Contains(text, ph) && t.refs[ph].hcl == "" {
			phs = append(phs, ph)
		}
	}
	if len(phs) == 0 {
		return ""
	}
	slices.Sort(phs)
	found := map[string]bool{}
	why := ""
	var walk func(n *yaml.Node, key bool)
	walk = func(n *yaml.Node, key bool) {
		if n.Kind == yaml.ScalarNode && strings.Contains(n.Value, maskPrefix) && why == "" {
			r := t.refs[n.Value]
			switch {
			case key:
				why = fmt.Sprintf("prints %s as an ID or argument name (line %d), which the converter doesn't translate", t.unmask(n.Value), n.Line)
			case r == nil || n.Tag != "!!str":
				why = fmt.Sprintf("prints pillar inside other text (%s, line %d), which the converter doesn't translate yet", t.unmask(n.Value), n.Line)
			default:
				found[n.Value], r.line, r.col = true, n.Line, n.Column
			}
		}
		for i, c := range n.Content {
			walk(c, n.Kind == yaml.MappingNode && i%2 == 0)
		}
	}
	walk(top, false)
	if why != "" {
		return why
	}
	for _, ph := range phs {
		r := t.refs[ph]
		if !found[ph] {
			return fmt.Sprintf("prints {{ %s }} outside a YAML value, which the converter doesn't translate", r.expr)
		}
		hcl, why := t.pillarValue(r, func(v string) bool { return fitsAt(text, ph, v, r.line, r.col) })
		if why != "" {
			return why
		}
		r.hcl = hcl
	}
	return ""
}

// fitsAt says whether YAML reads v, put in place of ph in text, as the
// text v at the same place.
func fitsAt(text, ph, v string, line, col int) bool {
	if strings.ContainsAny(v, "\n\r") || strings.Contains(v, maskPrefix) {
		return false
	}
	var doc yaml.Node
	if yaml.Unmarshal([]byte(strings.Replace(text, ph, v, 1)), &doc) != nil {
		return false
	}
	var at *yaml.Node
	var walk func(n *yaml.Node, key bool)
	walk = func(n *yaml.Node, key bool) {
		if !key && n.Line == line && n.Column == col && at == nil {
			at = n
		}
		for i, c := range n.Content {
			walk(c, n.Kind == yaml.MappingNode && i%2 == 0)
		}
	}
	walk(&doc, false)
	s, ok := text1(at)
	return ok && s == v
}

// pillarStep checks a converted state uses each pillar print it has only
// as a whole argument the step sets, which then reads it, and gives why
// not. A reason the state already has gets its prints back.
func (t *tree) pillarStep(d *decl, s *step, why string) string {
	if why != "" || len(t.refs) == 0 {
		return t.unmask(why)
	}
	var phs []string
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n == nil {
			return
		}
		if n.Kind == yaml.ScalarNode && t.refs[n.Value] != nil && !slices.Contains(phs, n.Value) {
			phs = append(phs, n.Value)
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	for _, a := range d.args {
		walk(a.val)
	}
	if len(phs) == 0 {
		return ""
	}
	whole := map[string]bool{}
	bad := ""
	for _, st := range append([]step{*s}, s.extra...) {
		for _, a := range st.attrs {
			v, isStr := a[1].(string)
			switch x := a[1].(type) {
			case hclwrite.Tokens:
				v = string(x.Bytes())
			case cty.Value:
				if x.Type() == cty.String && x.IsKnown() && !x.IsNull() {
					v = x.AsString()
				}
			}
			if isStr && t.refs[v] != nil {
				whole[v] = true
			} else if strings.Contains(v, maskPrefix) {
				bad = v
			}
		}
		for _, v := range append(append([]string{}, st.forEach...), st.notes...) {
			if strings.Contains(v, maskPrefix) {
				bad = v
			}
		}
		for _, b := range st.files {
			if strings.Contains(string(b), maskPrefix) {
				bad = maskPrefix
			}
		}
	}
	for _, ph := range phs {
		if !whole[ph] || bad != "" {
			return fmt.Sprintf("prints pillar ({{ %s }}) where the converter needs the value itself, not a host data reference", t.refs[ph].expr)
		}
	}
	return ""
}

// valueTokens is the HCL for a string argument: a pillar read's host data
// reference, or the text.
func (t *tree) valueTokens(v string) hclwrite.Tokens {
	if r := t.refs[v]; r != nil && r.hcl != "" {
		return ident1(r.hcl)
	}
	return hclwrite.TokensForValue(cty.StringVal(v))
}

// nfc is the fit for a template's print: templatefile writes the text as
// given, but OpenTofu composes text that isn't NFC.
func nfc(v string) bool { return norm.NFC.IsNormalString(v) }
