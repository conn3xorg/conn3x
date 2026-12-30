// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package salt

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
	"golang.org/x/text/unicode/norm"
	"gopkg.in/yaml.v3"

	"github.com/opentofu/opentofu/internal/conn3x/convert"
	j2 "github.com/opentofu/opentofu/internal/conn3x/convert/jinja"
)

// Salt 3008.6 renders both an SLS and a file.managed template with Jinja's
// trim_blocks and lstrip_blocks off: render_jinja_tmpl in
// salt/utils/templates.py takes them from jinja_sls_env for an SLS and
// jinja_env for a template (file.managed passes no sls), both {} in
// salt/config/__init__.py, as are the deprecated jinja_trim_blocks and
// jinja_lstrip_blocks. A #jinja2: first line changes them for one file.
var saltJinja = j2.Settings{}

// hostFacts is the conn3x_host data source the circuit reads each host's
// facts from.
const hostFacts = "data.conn3x_host.facts[each.key]"

// What an if may compare a grain to, by the conn3x_host fact holding the
// same value. Salt's values are from salt/grains/core.py in 3008.6: os is
// _derive_os_grain of os-release NAME, and os_family that through
// _OS_FAMILY_MAP, or ID_LIKE's last entry through _OS_FAMILY_ID_MAP, which
// agree with os_id and os_family on the distributions named here. On
// openSUSE and SLES, os is SUSE or NAME, which _OS_FAMILY_MAP makes Suse;
// on Alpine and Arch Linux, os is NAME less Linux, Alpine and Arch, which
// it leaves as they are. A derivative Salt doesn't map, such as one Conn3x
// reads as Red Hat family by ID_LIKE, can differ; the circuit says so above
// its facts.
var (
	families = map[string]string{"RedHat": "redhat", "Debian": "debian", "Suse": "suse", "Alpine": "alpine", "Arch": "arch"}
	oses     = map[string]string{"Debian": "debian", "Ubuntu": "ubuntu", "Rocky": "rocky", "AlmaLinux": "almalinux", "Fedora": "fedora"}
)

var (
	grainRef  = regexp.MustCompile(`^grains(?:\['(\w+)'\]|\["(\w+)"\]|\.(\w+)|\.get\('(\w+)'\)|\.get\("(\w+)"\))$`)
	grainTest = regexp.MustCompile(`^(grains\S*?)\s*(==|!=)\s*('[^'\\]*'|"[^"\\]*"|0|[1-9][0-9]*)$`)
	// jinjaTag is one Jinja tag, a print or a comment.
	jinjaTag = regexp.MustCompile(`\{[{%#].*?[}%#]\}`)
	ifTag    = regexp.MustCompile(`^\{%\s*(if|elif|else|endif)(?:\s+(.*?))?\s*%\}$`)
)

// grainsOSFamily prints Salt's os_family from conn3x_host's, and fails the
// plan on a family families doesn't name rather than print a wrong one.
const grainsOSFamily = `{ redhat = "RedHat", debian = "Debian", suse = "Suse", alpine = "Alpine", arch = "Arch" }[` + hostFacts + `.os_family]`

const grainsTaken = "it takes == or != of grains['os_family'] to 'RedHat', 'Debian', 'Suse', 'Alpine' or 'Arch', of grains['os'] to 'Debian', 'Ubuntu', 'Rocky', 'AlmaLinux' or 'Fedora', or of grains['osmajorrelease'] to a whole number"

// grainName is the grain ref reads, as grains['x'], grains.x or
// grains.get('x'), or "".
func grainName(ref string) string {
	m := grainRef.FindStringSubmatch(ref)
	if m == nil {
		return ""
	}
	return m[1] + m[2] + m[3] + m[4] + m[5]
}

// grainCond is the HCL for a test of a grain against a literal, which
// holds on the same hosts, or "". osmajorrelease is a whole number, which
// equals no text.
func grainCond(test string) string {
	m := grainTest.FindStringSubmatch(test)
	if m == nil {
		return ""
	}
	lit, quoted := m[3], m[3][0] == '\'' || m[3][0] == '"'
	if quoted {
		lit = lit[1 : len(lit)-1]
	}
	var fact, val string
	switch g := grainName(m[1]); {
	case g == "os_family" && quoted && families[lit] != "":
		fact, val = hostFacts+".os_family", strconv.Quote(families[lit])
	case g == "os" && quoted && oses[lit] != "":
		fact, val = hostFacts+".os_id", strconv.Quote(oses[lit])
	case g == "osmajorrelease" && !quoted:
		// int(osrelease.split(".")[0]), osrelease being VERSION_ID.
		fact, val = `tonumber(split(".", `+hostFacts+`.os_version)[0])`, lit
	default:
		return ""
	}
	return fact + " " + m[2] + " " + val
}

// and joins conditions, each in parentheses where it has more than one.
func and(conds ...string) string {
	var parts []string
	for _, c := range conds {
		if c != "" {
			parts = append(parts, c)
		}
	}
	if len(parts) == 1 {
		return parts[0]
	}
	for i, p := range parts {
		parts[i] = "(" + p + ")"
	}
	return strings.Join(parts, " && ")
}

// branch is the condition an if's current branch is taken on.
type branch struct {
	prev []string // the tests of the branches before it, each false
	cur  string   // its own, "" for an else
	kw   string   // the tag that opened it
	line int      // the if's
}

func (b branch) cond() string {
	conds := make([]string, 0, len(b.prev)+1)
	for _, p := range b.prev {
		conds = append(conds, "!("+p+")")
	}
	return and(append(conds, b.cur)...)
}

// slsIfs reads the Jinja of an SLS: only {% if %}, {% elif %}, {% else %}
// and {% endif %} on a grain, each alone on its line. Salt renders a tag
// as nothing and keeps its line and the whitespace around it, with
// trim_blocks and lstrip_blocks off, so what it gives YAML is text with
// the tags taken out and only the branches whose tests hold. It returns
// that text with every branch, the condition each line is under, by line
// from 1, and each tag's keyword, by line. A print prints takes, giving
// what to put in its place, is replaced before that; one it gives "" for
// is Jinja the converter doesn't read.
func slsIfs(text string, prints func(expr string) string) (string, map[int]string, map[int]string, string) {
	if strings.HasPrefix(text, "#jinja2:") {
		return "", nil, nil, "changes Jinja's settings in a #jinja2: line, which the converter doesn't read"
	}
	lines := strings.Split(text, "\n")
	conds, tags := map[int]string{}, map[int]string{}
	var stack []branch
	for i, l := range lines {
		n := i + 1
		under := make([]string, len(stack))
		for j, b := range stack {
			under[j] = b.cond()
		}
		conds[n] = and(under...)
		l = jinjaTag.ReplaceAllStringFunc(l, func(tok string) string {
			if strings.HasPrefix(tok, "{{") && strings.HasSuffix(tok, "}}") {
				if ph := prints(strings.TrimSpace(tok[2 : len(tok)-2])); ph != "" {
					return ph
				}
			}
			return tok
		})
		lines[i] = l
		tok := jinjaTag.FindString(l)
		if tok == "" && !strings.Contains(l, "{%") && !strings.Contains(l, "{{") && !strings.Contains(l, "{#") {
			continue
		}
		controlled := strings.HasPrefix(tok, "{%") && strings.ContainsAny(tok[2:3]+tok[len(tok)-3:len(tok)-2], "-+")
		m := ifTag.FindStringSubmatch(tok)
		switch {
		case m == nil && !controlled:
			if tok == "" {
				tok = strings.TrimSpace(l)
			}
			return "", nil, nil, fmt.Sprintf("uses Jinja other than {%% if %%} on a grain around whole states: %s (line %d)", tok, n)
		case controlled || strings.TrimSpace(l) != tok:
			return "", nil, nil, fmt.Sprintf("has a Jinja tag with text beside it, or whitespace control, on line %d, which can join lines of YAML", n)
		}
		kw, test := m[1], m[2]
		tags[n] = kw
		lines[i] = strings.Replace(l, tok, "", 1)
		if kw != "if" && (len(stack) == 0 || kw != "endif" && stack[len(stack)-1].kw == "else") {
			return "", nil, nil, fmt.Sprintf("has {%% %s %%} (line %d) where Jinja finds no if to go with it", kw, n)
		}
		if (kw == "else" || kw == "endif") != (test == "") {
			return "", nil, nil, fmt.Sprintf("has %s (line %d), which Jinja can't read", tok, n)
		}
		cond := ""
		if kw == "if" || kw == "elif" {
			if cond = grainCond(test); cond == "" {
				return "", nil, nil, fmt.Sprintf("tests %s in an {%% if %%} (line %d), which the converter can't translate: %s", test, n, grainsTaken)
			}
		}
		switch top := len(stack) - 1; kw {
		case "if":
			stack = append(stack, branch{cur: cond, kw: kw, line: n})
		case "elif", "else":
			stack[top] = branch{prev: append(stack[top].prev, stack[top].cur), cur: cond, kw: kw, line: stack[top].line}
		case "endif":
			stack = stack[:top]
		}
	}
	if len(stack) > 0 {
		return "", nil, nil, fmt.Sprintf("has a {%% if %%} that doesn't end (line %d)", stack[len(stack)-1].line)
	}
	return strings.Join(lines, "\n"), conds, tags, ""
}

// wrapsWhole checks that each tag stands between whole top-level entries:
// the next line with something on it, but for comments at the start of a
// line, is another tag or a top-level key.
func wrapsWhole(text string, tags map[int]string, top *yaml.Node) string {
	keys := map[int]bool{}
	for i := 0; i < len(top.Content); i += 2 {
		keys[top.Content[i].Line] = true
	}
	lines := strings.Split(text, "\n")
	for _, n := range slices.Sorted(maps.Keys(tags)) {
		for j := n + 1; j <= len(lines); j++ {
			l := lines[j-1]
			if tags[j] != "" || keys[j] {
				break
			}
			if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "#") {
				return fmt.Sprintf("has {%% %s %%} (line %d) inside a state, where the converter takes an if only around whole states", tags[n], n)
			}
		}
	}
	return ""
}

// saltTmpl reads a file.managed template, which Salt renders with the
// state's context over its defaults, grains, pillar, the salt functions
// and opts.
type saltTmpl struct {
	t         *tree
	path, src string
	ctx       map[string]*yaml.Node
	vars      map[string]string     // what the step passes, by name, as HCL
	ifs       convert.Names[string] // vars's names for ifs, by line
	lines     convert.Lines
}

func (s *saltTmpl) at(i int) string { return j2.At(s.path, s.src, i) }

// hclWords are the names templatefile reads as keywords in ${ } or %{ }.
var hclWords = set("for", "in", "if", "else", "endif", "endfor", "true", "false", "null")

func (s *saltTmpl) pass(name, expr string, at string) string {
	if have, ok := s.vars[name]; ok && have != expr {
		return fmt.Sprintf("prints %q (%s), a name the converter also uses for something else", name, at)
	}
	s.vars[name] = expr
	return ""
}

func (s *saltTmpl) Print(expr string, start int) (j2.Node[struct{}], string) {
	at := s.at(start)
	_, grainsSet := s.ctx["grains"]
	_, pillarSet := s.ctx["pillar"]
	_, saltSet := s.ctx["salt"]
	pillarSet = pillarSet || saltSet && strings.HasPrefix(expr, "salt")
	switch g := grainName(expr); {
	case identifier.MatchString(expr):
		v, set := s.ctx[expr]
		text, ok := text1(v)
		switch {
		case !set:
			return j2.Node[struct{}]{}, fmt.Sprintf("refers to %q (%s), which neither context nor defaults sets", expr, at)
		case !ok:
			return j2.Node[struct{}]{}, fmt.Sprintf("prints %q (%s), which context or defaults sets to something other than text, which Jinja prints the Python way", expr, at)
		case hclWords[expr]:
			return j2.Node[struct{}]{}, fmt.Sprintf("prints %q (%s), a name templatefile reads as a keyword", expr, at)
		case !norm.NFC.IsNormalString(text):
			return j2.Node[struct{}]{}, fmt.Sprintf("prints %q (%s), whose value %s", expr, at, notNFC)
		}
		return j2.Node[struct{}]{Print: expr}, s.pass(expr, string(hclwrite.TokensForValue(cty.StringVal(text)).Bytes()), at)
	case g == "os_family" && !grainsSet:
		return j2.Node[struct{}]{Print: "grains_os_family"}, s.pass("grains_os_family", grainsOSFamily, at)
	case g != "" && !grainsSet:
		return j2.Node[struct{}]{}, fmt.Sprintf("prints the grain %s (%s), which conn3x_host has no exact match for", g, at)
	case readRef(expr) != nil && !pillarSet:
		hcl, why := s.t.pillarValue(readRef(expr), nfc)
		if why != "" {
			return j2.Node[struct{}]{}, fmt.Sprintf("%s (%s)", why, at)
		}
		name := "pillar_" + strconv.Itoa(len(s.vars))
		for _, have := range slices.Sorted(maps.Keys(s.vars)) {
			if s.vars[have] == hcl && strings.HasPrefix(have, "pillar_") {
				name = have
			}
		}
		return j2.Node[struct{}]{Print: name}, s.pass(name, hcl, at)
	case strings.HasPrefix(expr, "pillar"):
		return j2.Node[struct{}]{}, fmt.Sprintf("reads pillar (%s, %s) other than as pillar['a'], pillar.get('a') or salt['pillar.get']('a:b'), with a text default", expr, at)
	case strings.HasPrefix(expr, "salt[") || strings.HasPrefix(expr, "salt."):
		return j2.Node[struct{}]{}, fmt.Sprintf("calls a Salt function (%s, %s), which the converter can't run", expr, at)
	}
	return j2.Node[struct{}]{}, fmt.Sprintf("uses a Jinja expression other than a context or defaults value, or grains['os_family'], {{ %s }} (%s)", expr, at)
}

func (s *saltTmpl) If(test string, start int) (string, string) {
	at := s.at(start)
	cond := ""
	if _, set := s.ctx["grains"]; !set {
		cond = grainCond(test)
	}
	if cond == "" {
		return "", fmt.Sprintf("tests %q in an if (%s), which the converter can't translate: %s", test, at, grainsTaken)
	}
	line := s.lines.At(s.src, start)
	// A name a print took for something else is refused, so the ifs'
	// names stay the ones trying each in turn gives.
	name := s.ifs.Name(fmt.Sprintf("if_%d", line), cond, func(n string) bool { return s.vars[n] != "" && s.vars[n] != cond })
	return name, s.pass(name, cond, at)
}

func (s *saltTmpl) Elif(test string, start int) (string, string) { return s.If(test, start) }
func (s *saltTmpl) Else()                                        {}
func (s *saltTmpl) EndIf()                                       {}
func (s *saltTmpl) EndFor(int) string                            { return "" }
func (s *saltTmpl) Fixed(string) (bool, bool)                    { return false, false }
func (s *saltTmpl) Drop(string)                                  {}

func (s *saltTmpl) For(_ string, start int) (*j2.Node[struct{}], string) {
	return nil, fmt.Sprintf("uses {%% for %%} (%s), which the converter doesn't translate in a Salt template yet", s.at(start))
}

var identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// templateState makes file.managed with template: jinja a template step,
// from a salt:// source in the state tree, rendered as Salt's
// render_jinja_tmpl does: Jinja drops the template's last line break and
// Salt adds one back when the template ends in one.
func (t *tree) templateState(d *decl, s *step) string {
	src := d.get("source")
	switch {
	case !null(d.get("contents")) || null(src):
		return "renders its contents with Jinja; only a salt:// source in the state tree converts as a template"
	case src.Kind == yaml.SequenceNode:
		return "lists fallback sources, and a step takes one"
	}
	sv, ok := text1(src)
	switch {
	case !ok:
		return "has a source Salt's YAML reads as something other than text; quote it"
	case !strings.HasPrefix(sv, "salt://"):
		return fmt.Sprintf("renders %s with Jinja; only a salt:// source in the state tree converts as a template", sv)
	}
	ctx := map[string]*yaml.Node{}
	for _, k := range []string{"defaults", "context"} {
		n := d.get(k)
		if null(n) {
			continue
		}
		if n.Kind != yaml.MappingNode {
			return "sets " + k + " to something other than a mapping of names to values"
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			ctx[n.Content[i].Value] = n.Content[i+1]
		}
	}
	rel, b, why := t.treeFile(sv, "renders")
	if why != "" {
		return why
	}
	text := string(b)
	switch {
	case strings.Contains(text, "\r"):
		return fmt.Sprintf("renders %s, which has Windows line endings, which Jinja writes as \\n", sv)
	case strings.HasPrefix(text, "#jinja2:"):
		return fmt.Sprintf("renders %s, which changes Jinja's settings in a #jinja2: line", sv)
	}
	h := &saltTmpl{t: t, path: rel, src: strings.TrimSuffix(text, "\n"), ctx: ctx, vars: map[string]string{}}
	nodes, why := j2.Parse(rel, h.src, saltJinja, h)
	if why != "" {
		return fmt.Sprintf("renders %s, a template that %s", sv, why)
	}
	for k, v := range h.vars {
		if strings.Contains(v, hostFacts) {
			s.facts = true
		}
		h.vars[k] = t.factsIn(v)
	}
	if strings.HasSuffix(text, "\n") {
		nodes = append(nodes, j2.Node[struct{}]{Text: "\n"})
	}
	out := "templates/" + strings.TrimSuffix(strings.TrimSuffix(rel, ".j2"), ".jinja") + ".tftpl"
	tftpl := j2.Write(nodes)
	if have, ok := t.tmpls[out]; ok && string(have) != string(tftpl) {
		return fmt.Sprintf("renders %s, which would be written to %s, where another template already is", sv, out)
	}
	t.tmpls[out] = tftpl
	s.block, s.nameKey, s.files = "template", "destination", map[string][]byte{out: tftpl}
	s.attrs = append(s.attrs, [2]any{"source", ident1(`"${path.module}/` + quoted(out) + `"`)})
	if len(h.vars) > 0 {
		var lines []string
		for _, k := range slices.Sorted(maps.Keys(h.vars)) {
			lines = append(lines, k+" = "+h.vars[k])
		}
		s.attrs = append(s.attrs, [2]any{"vars", ident1("{\n" + strings.Join(lines, "\n") + "\n}")})
	}
	return ""
}
