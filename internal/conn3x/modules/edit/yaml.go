// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package edit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// YAMLValue is one value in a YAML file, named and written as a JSONValue
// is: a path such as server.port or tls-san[0], and the value as JSON.
type YAMLValue struct {
	Path     string
	Value    string // JSON, as jsonencode writes it
	State    State
	Document *int // which document of a file with several, from 0
}

// Validate checks a YAMLValue before anything reaches the host.
func (c YAMLValue) Validate() error {
	if err := (JSONValue{Path: c.Path, Value: c.Value, State: c.State}).Validate(); err != nil {
		return err
	}
	if c.Document != nil && *c.Document < 0 {
		return fmt.Errorf("document counts from 0, so %d isn't one", *c.Document)
	}
	return nil
}

// ApplyYAMLValue returns content with the value set, or taken out, and
// every other byte as it was, comments included. The new text goes where
// the old value was; the document is never encoded again. A value that's
// already equal, however it's written, is left alone.
func ApplyYAMLValue(content string, c YAMLValue) (out string, err error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	// A yaml.v3 decode that panicked (see decodeYAML) refuses the edit and
	// leaves the file alone; any other panic is a bug and goes on up.
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(unreadableYAML); !ok {
				panic(r)
			}
			out, err = "", fmt.Errorf("key %q: a merged mapping in the file has a list or mapping as a key, which Conn3x can't read, so it left the file alone", c.Path)
		}
	}()
	out, err = c.apply(content)
	if err != nil || out == content {
		return out, err
	}
	// Whatever the splice did, the file must read as before but for this
	// one value; a value that would add keys, or a span read wrong, stops
	// here and nothing is written.
	if err := c.changesOnlyItsValue(content, out); err != nil {
		return "", fmt.Errorf("key %q: Conn3x couldn't set this value without changing more of the file (%v), so it left the file alone", c.Path, err)
	}
	return out, nil
}

// unreadableYAML is what decodeYAML panics with for ApplyYAMLValue to
// recover.
type unreadableYAML struct{}

// decodeYAML runs one yaml.v3 decode into Go values. yaml.v3 panics on a
// mapping that merges in one with a list or mapping for a key; that panic
// becomes unreadableYAML, so ApplyYAMLValue recovers it and nothing else.
func decodeYAML(decode func() error) error {
	defer func() {
		if recover() != nil {
			panic(unreadableYAML{})
		}
	}()
	return decode()
}

func yamlDocs(content string) ([]*yaml.Node, error) {
	var docs []*yaml.Node
	dec := yaml.NewDecoder(strings.NewReader(content))
	for {
		var n yaml.Node
		err := dec.Decode(&n)
		if err == io.EOF {
			return docs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("the file isn't valid YAML: %w", err)
		}
		docs = append(docs, &n)
	}
}

// pick is the index of the document to edit, or -1 when the one asked
// for isn't there.
func (c YAMLValue) pick(docs []*yaml.Node) (int, error) {
	if c.Document == nil {
		if len(docs) > 1 {
			return 0, fmt.Errorf("the file holds %d YAML documents; set document to say which, counting from 0", len(docs))
		}
		return 0, nil
	}
	if *c.Document >= len(docs) {
		return -1, nil
	}
	return *c.Document, nil
}

type yamlEditor struct {
	c      YAMLValue
	b      string
	lines  []string // without their \n; a CRLF line keeps its \r
	starts []int
	nl     string
	docs   []*yaml.Node
}

func newYAMLEditor(content string, c YAMLValue) *yamlEditor {
	e := &yamlEditor{c: c, b: content, lines: strings.Split(content, "\n"), nl: "\n"}
	if strings.Contains(content, "\r\n") {
		e.nl = "\r\n"
	}
	at := 0
	for _, l := range e.lines {
		e.starts = append(e.starts, at)
		at += len(l) + 1
	}
	// yaml.v3 skips a byte order mark without counting a column; so does
	// the first line here, and the mark stays.
	if strings.HasPrefix(content, "\ufeff") {
		e.starts[0] += len("\ufeff")
		e.lines[0] = e.lines[0][len("\ufeff"):]
	}
	return e
}

// offset turns a node's 1-based line and column, which yaml.v3 counts in
// characters, into a byte offset.
// An empty node at the end of a file with no newline after its last
// line, as after --- or ? key, sits on a line past the last: the end.
func (e *yamlEditor) offset(n *yaml.Node) int {
	if n.Line-1 >= len(e.starts) {
		return len(e.b)
	}
	i := e.starts[n.Line-1]
	for k := 1; k < n.Column && i < len(e.b); k++ {
		_, w := utf8.DecodeRuneInString(e.b[i:])
		i += w
	}
	return i
}

// lineStart is where line i starts, or the end past the last line.
func (e *yamlEditor) lineStart(i int) int {
	if i >= len(e.starts) {
		return len(e.b)
	}
	return e.starts[i]
}

// lineEnd is where line i's text ends, before its \r\n or \n.
func (e *yamlEditor) lineEnd(i int) int {
	if i >= len(e.lines) {
		return len(e.b)
	}
	return e.starts[i] + len(strings.TrimSuffix(e.lines[i], "\r"))
}

func (e *yamlEditor) splice(start, end int, text string) string {
	return e.b[:start] + text + e.b[end:]
}

func (c YAMLValue) apply(content string) (string, error) {
	steps, _ := (JSONValue{Path: c.Path}).steps()
	// yaml.v3 counts a lone \r, U+0085, U+2028 and U+2029 as line breaks
	// too; Conn3x counts lines by \n, so it would edit the wrong place.
	if strings.ContainsAny(strings.ReplaceAll(content, "\r\n", ""), "\r\u0085\u2028\u2029") {
		return "", errors.New("the file breaks lines with a lone \\r, U+0085, U+2028 or U+2029, which Conn3x doesn't edit; only \\n and \\r\\n line endings")
	}
	docs, err := yamlDocs(content)
	if err != nil {
		return "", err
	}
	e := newYAMLEditor(content, c)
	e.docs = docs
	if len(docs) == 0 {
		if c.State == Absent {
			return content, nil
		}
		if c.Document != nil && *c.Document > 0 {
			return "", fmt.Errorf("document %d isn't there: the file holds no YAML", *c.Document)
		}
		// Nothing but comments or blank lines: the value goes at the end.
		text, err := e.newKeys(steps, 0, 0, false)
		if err != nil {
			return "", err
		}
		if content != "" && content != "\ufeff" && !strings.HasSuffix(content, "\n") {
			content += e.nl
		}
		return content + text + e.nl, nil
	}
	idx, err := c.pick(docs)
	if err != nil {
		return "", err
	}
	if idx < 0 {
		if c.State == Absent {
			return content, nil
		}
		return "", fmt.Errorf("document %d isn't there: the file holds %d", *c.Document, len(docs))
	}
	if len(docs[idx].Content) == 0 {
		return "", errors.New("the document is empty, so there's no mapping to set a key in")
	}
	cur := docs[idx].Content[0]
	var parentKey *yaml.Node // the key whose value cur is, in a block mapping
	for n, st := range steps {
		if err := c.plainNode(cur); err != nil {
			return "", err
		}
		last := n == len(steps)-1
		if st.index >= 0 {
			if cur.Kind != yaml.SequenceNode {
				return "", fmt.Errorf("key %q: [%d] is on something that isn't a list", c.Path, st.index)
			}
			if st.index >= len(cur.Content) {
				if c.State == Absent {
					return content, nil
				}
				return "", fmt.Errorf("key %q: the list has %d elements, so [%d] isn't there to set", c.Path, len(cur.Content), st.index)
			}
			if last {
				if c.State == Absent {
					return "", fmt.Errorf("key %q ends in a list index; Conn3x takes out keys, not list elements", c.Path)
				}
				return e.replace(cur.Content[st.index], cur.Style&yaml.FlowStyle != 0)
			}
			cur, parentKey = cur.Content[st.index], nil
			continue
		}
		if cur.Kind == yaml.ScalarNode && cur.Tag == "!!null" && cur.Style&yaml.TaggedStyle == 0 {
			// server: with nothing, or ~, after it: an empty mapping to fill.
			if c.State == Absent {
				return content, nil
			}
			return e.fillNull(cur, parentKey, steps, n)
		}
		if cur.Kind != yaml.MappingNode {
			return "", fmt.Errorf("key %q: %q is on something that isn't a mapping", c.Path, st.key)
		}
		found := -1
		for i := 0; i < len(cur.Content); i += 2 {
			if cur.Content[i].ShortTag() == "!!merge" {
				return "", fmt.Errorf("key %q: the mapping holding %q merges in another with <<, so one edit could change several places; Conn3x leaves it alone", c.Path, st.key)
			}
			if t := cur.Content[i].ShortTag(); t != "!!str" {
				return "", fmt.Errorf("key %q: the mapping holding %q has a key, %s, that isn't a string (%s); Conn3x leaves it alone", c.Path, st.key, cur.Content[i].Value, t)
			}
			if cur.Content[i].Value == st.key {
				found = i
			}
		}
		if found < 0 {
			if c.State == Absent {
				return content, nil
			}
			return e.insert(cur, steps, n)
		}
		if before := strings.TrimRight(e.b[e.lineStart(cur.Content[found].Line-1):e.offset(cur.Content[found])], " \t"); strings.HasSuffix(before, "?") {
			return "", fmt.Errorf("key %q: %q is written as an explicit ? key, which Conn3x leaves alone", c.Path, st.key)
		}
		if last {
			if c.State == Absent {
				if err := c.plainNode(cur.Content[found+1]); err != nil {
					return "", err
				}
				out, err := e.drop(cur, found)
				if err == nil && out == content {
					return "", fmt.Errorf("key %q: Conn3x found the key but couldn't take it out, so it left the file alone", c.Path)
				}
				return out, err
			}
			return e.replace(cur.Content[found+1], cur.Style&yaml.FlowStyle != 0)
		}
		parentKey = nil
		if cur.Style&yaml.FlowStyle == 0 {
			parentKey = cur.Content[found]
		}
		cur = cur.Content[found+1]
	}
	return content, nil
}

// fillNull writes steps[n:] where the null n is: under a key in a block
// mapping, as keys on the lines after it, indented two deeper; anywhere
// else, as a flow mapping in the null's place.
func (e *yamlEditor) fillNull(n, key *yaml.Node, steps []jsonStep, at int) (string, error) {
	if err := e.c.plainNode(n); err != nil {
		return "", err
	}
	start, end := e.offset(n), e.offset(n)
	if n.Value != "" {
		var err error
		if end, err = e.end(n, start, key == nil); err != nil {
			return "", err
		}
	}
	if key == nil && at == 0 && n.Value == "" {
		// An empty document, as after a lone ---: the keys go on their
		// own lines where it is.
		text, err := e.newKeys(steps, 0, 0, false)
		if err != nil {
			return "", err
		}
		if start > 0 && e.b[start-1] != '\n' {
			text = e.nl + text
		}
		if start == len(e.b) || e.b[start] != '\n' && e.b[start] != '\r' {
			text += e.nl
		}
		return e.splice(start, start, text), nil
	}
	if key == nil {
		text, err := e.newKeys(steps, at, 0, true)
		if err != nil {
			return "", err
		}
		if n.Value == "" {
			text = e.sep(start) + "{" + text + "}"
		} else {
			text = "{" + text + "}"
		}
		return e.splice(start, end, text), nil
	}
	indent := key.Column - 1 + 2
	text, err := e.newKeys(steps, at, indent, false)
	if err != nil {
		return "", err
	}
	for n.Value != "" && start > 0 && (e.b[start-1] == ' ' || e.b[start-1] == '\t') {
		start--
	}
	le := e.lineEnd(n.Line - 1)
	return e.b[:start] + e.b[end:le] + e.nl + strings.Repeat(" ", indent) + text + e.b[le:], nil
}

// sep is the space a value written at offset i needs after its colon or
// dash, unless one is there already.
func (e *yamlEditor) sep(i int) string {
	if i > 0 && (e.b[i-1] == ' ' || e.b[i-1] == '\t') {
		return ""
	}
	return " "
}

// plainNode refuses a node that's shared with other places, where one
// edit would change several.
func (c YAMLValue) plainNode(n *yaml.Node) error {
	switch {
	case n.Kind == yaml.AliasNode:
		return fmt.Errorf("key %q goes through the alias *%s, so one edit would change several places; Conn3x leaves it alone", c.Path, n.Value)
	case n.Anchor != "":
		return fmt.Errorf("key %q goes through the anchor &%s, so one edit could change several places; Conn3x leaves it alone", c.Path, n.Anchor)
	}
	return nil
}

// yamlEqual says whether n holds the JSON value v, compared as values.
func yamlEqual(n *yaml.Node, v string) bool {
	var x any
	if decodeYAML(func() error { return n.Decode(&x) }) != nil {
		return false
	}
	return anyEqualsJSON(x, v)
}

func anyEqualsJSON(x any, v string) bool {
	j, err := json.Marshal(x)
	return err == nil && jsonEqual(j, []byte(v))
}

// replace writes the value over n, where n is.
func (e *yamlEditor) replace(n *yaml.Node, flow bool) (string, error) {
	c := e.c
	if err := c.plainNode(n); err != nil {
		return "", err
	}
	if yamlEqual(n, c.Value) {
		return e.b, nil
	}
	switch {
	case n.Style&yaml.TaggedStyle != 0:
		return "", fmt.Errorf("key %q: the value has an explicit tag, %s; Conn3x leaves tagged values alone", c.Path, n.Tag)
	case n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
		return "", fmt.Errorf("key %q: the value is a block scalar (| or >), which Conn3x doesn't replace; write the file with template, or set a value on one line", c.Path)
	case n.Kind != yaml.ScalarNode && n.Style&yaml.FlowStyle == 0:
		return "", fmt.Errorf("key %q: the value is a block %s spanning lines, which Conn3x doesn't replace whole; set what's in it one key or element at a time", c.Path, kindName(n))
	}
	text, err := yamlText(c.Value, n, flow)
	if err != nil {
		return "", err
	}
	start := e.offset(n)
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" && n.Value == "" {
		// key: with nothing after it; the node sits just past the colon.
		return e.splice(start, start, e.sep(start)+text), nil
	}
	end, err := e.end(n, start, flow)
	if err != nil {
		return "", err
	}
	return e.splice(start, end, text), nil
}

func kindName(n *yaml.Node) string {
	if n.Kind == yaml.SequenceNode {
		return "list"
	}
	return "mapping"
}

// end finds where n ends: a scalar on one line, a quoted scalar or a
// flow collection, after any tag or anchor before it from start. It
// checks that the text it found reads back as n, and nothing more.
func (e *yamlEditor) end(n *yaml.Node, start int, flow bool) (int, error) {
	b := e.b
	s := skipProps(b, start)
	i, ok := s, true
	switch {
	case n.Kind == yaml.ScalarNode && n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0:
		i, ok = quotedEnd(b, s)
	case n.Kind == yaml.ScalarNode:
		for ; i < len(b) && b[i] != '\n' && b[i] != '\r'; i++ {
			if b[i] == '#' && i > 0 && (b[i-1] == ' ' || b[i-1] == '\t') {
				break
			}
			if flow && (strings.IndexByte(",]}", b[i]) >= 0 || b[i] == ':' && endsToken(b, i+1)) {
				break
			}
		}
		for i > s && (b[i-1] == ' ' || b[i-1] == '\t') {
			i--
		}
	default:
		i, ok = flowEnd(b, s)
	}
	var got, want any
	if n.Kind == yaml.ScalarNode && n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0 {
		// A quoted scalar's text is its value, whatever tag is before it.
		want = n.Value
	} else if decodeYAML(func() error { return n.Decode(&want) }) != nil {
		ok = false
	}
	if ok {
		got, ok = decodeOne(b[s:i])
	}
	if !ok || !sameData(got, want) {
		return 0, fmt.Errorf("key %q: the value spans lines, or is written in a way Conn3x can't find the end of; Conn3x replaces a value written on one line", e.c.Path)
	}
	return i, nil
}

// decodeOne reads text as exactly one YAML value.
func decodeOne(text string) (any, bool) {
	dec := yaml.NewDecoder(strings.NewReader(text))
	var v, more any
	if decodeYAML(func() error { return dec.Decode(&v) }) != nil || decodeYAML(func() error { return dec.Decode(&more) }) != io.EOF {
		return nil, false
	}
	return v, true
}

// endsToken says whether b[i] ends a plain token: a space, a line break,
// a flow indicator or the end.
func endsToken(b string, i int) bool {
	return i >= len(b) || strings.IndexByte(" \t\r\n,[]{}", b[i]) >= 0
}

// skipProps steps over the tags, anchors, spaces, line breaks and
// comments before a node's value from i.
func skipProps(b string, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			i++
		case '#':
			if i > 0 && strings.IndexByte(" \t\r\n", b[i-1]) < 0 {
				return i
			}
			for i < len(b) && b[i] != '\n' {
				i++
			}
		case '!', '&':
			i = propEnd(b, i)
		default:
			return i
		}
	}
	return i
}

// propEnd is the offset just past the tag, anchor or alias at b[i]; a
// verbatim tag, !<...>, may hold commas and brackets.
func propEnd(b string, i int) int {
	if strings.HasPrefix(b[i:], "!<") {
		if j := strings.IndexByte(b[i:], '>'); j > 0 {
			return i + j + 1
		}
	}
	for i < len(b) && !endsToken(b, i) {
		i++
	}
	return i
}

// quotedEnd is the offset just past the quoted scalar starting at b[i].
func quotedEnd(b string, i int) (int, bool) {
	if i >= len(b) || b[i] != '"' && b[i] != '\'' {
		return 0, false
	}
	q := b[i]
	for i++; i < len(b); i++ {
		switch {
		case q == '"' && b[i] == '\\':
			i++
		case b[i] == q && q == '\'' && i+1 < len(b) && b[i+1] == '\'':
			i++
		case b[i] == q:
			return i + 1, true
		}
	}
	return 0, false
}

// flowEnd is the offset just past the flow collection starting at b[i],
// read token by token: a quote opens a quoted scalar only where a token
// starts, and a # starts a comment only after a space.
func flowEnd(b string, i int) (int, bool) {
	if i >= len(b) || b[i] != '[' && b[i] != '{' {
		return 0, false
	}
	depth := 0
	for i < len(b) {
		ch := b[i]
		switch {
		case strings.IndexByte(" \t\r\n,", ch) >= 0:
			i++
		case ch == '#':
			for i < len(b) && b[i] != '\n' {
				i++
			}
		case ch == '[' || ch == '{':
			depth++
			i++
		case ch == ']' || ch == '}':
			depth--
			i++
			if depth == 0 {
				return i, true
			}
		case (ch == '?' || ch == ':') && endsToken(b, i+1):
			i++
		case ch == '!' || ch == '&' || ch == '*':
			i = propEnd(b, i)
		case ch == '"' || ch == '\'':
			j, ok := quotedEnd(b, i)
			if !ok {
				return 0, false
			}
			i = j
			if i < len(b) && b[i] == ':' {
				// "k":v, as JSON writes it: the colon needs no space.
				i++
			}
		default:
			// A plain scalar, which may run on over line breaks.
			for i++; i < len(b); {
				c := b[i]
				if strings.IndexByte(",[]{}", c) >= 0 || c == ':' && endsToken(b, i+1) {
					break
				}
				if strings.IndexByte(" \t\r\n", c) >= 0 {
					j := i
					for j < len(b) && strings.IndexByte(" \t\r\n", b[j]) >= 0 {
						j++
					}
					if j == len(b) || b[j] == '#' || strings.IndexByte(",[]{}", b[j]) >= 0 || b[j] == ':' && endsToken(b, j+1) {
						break
					}
					i = j
					continue
				}
				i++
			}
		}
	}
	return 0, false
}

// blockEnd is the last line of the block item whose first line is line,
// with its key or dash at column indent: the lines after it indented
// deeper, or, under a mapping, list entries at the same column. Blank
// and comment lines after it belong to what follows.
func (e *yamlEditor) blockEnd(line, indent int) int {
	last := line
	for i := line + 1; i < len(e.lines); i++ {
		t := strings.TrimSuffix(e.lines[i], "\r")
		s := strings.TrimLeft(t, " ")
		ind := len(t) - len(s)
		switch {
		case s == "" || strings.HasPrefix(s, "#"):
			// A comment, however deep, belongs to what follows it; one
			// between deeper lines is taken with them.
		case ind > indent || ind == indent && (s == "-" || strings.HasPrefix(s, "- ")):
			last = i
		default:
			return last
		}
	}
	return last
}

// pairEnd is the last line of key k and its value v in a block mapping.
// A quoted scalar or a flow collection anywhere in them may run on to
// lines indented no deeper than k, even lines starting with # or !, so
// each one's end is read from its text; one that can't be read is an
// error, never a guess from indentation.
func (e *yamlEditor) pairEnd(k, v *yaml.Node) (int, error) {
	last := e.blockEnd(k.Line-1, k.Column-1)
	var walk func(n *yaml.Node) error
	walk = func(n *yaml.Node) error {
		quoted := n.Kind == yaml.ScalarNode && n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0
		if quoted || (n.Kind == yaml.MappingNode || n.Kind == yaml.SequenceNode) && n.Style&yaml.FlowStyle != 0 {
			end, err := e.end(n, e.offset(n), false)
			if err != nil {
				return err
			}
			if l := e.lineOf(end); l > last {
				last = e.blockEnd(l, k.Column-1)
			}
			return nil
		}
		if n.Kind == yaml.ScalarNode && n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
			// A block scalar's lines may start with #: it runs on while
			// lines are blank or indented as deep as its first.
			if l := e.blockScalarEnd(n); l > last {
				last = e.blockEnd(l, k.Column-1)
			}
			return nil
		}
		for _, c := range n.Content {
			if err := walk(c); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(k); err != nil {
		return 0, err
	}
	return last, walk(v)
}

// lineOf is the line holding byte offset off.
func (e *yamlEditor) lineOf(off int) int {
	return sort.Search(len(e.starts), func(i int) bool { return e.starts[i] > off }) - 1
}

// blockScalarEnd is the last non-blank line of block scalar n. Its | or
// > may sit lines after its tag, and with an indentation digit its
// first line may be deeper than the rest, so the indentation is read
// from how the first line of text came out in the value.
func (e *yamlEditor) blockScalarEnd(n *yaml.Node) int {
	h := e.lineOf(skipProps(e.b, e.offset(n)))
	lead := -1
	for _, l := range strings.Split(n.Value, "\n") {
		if t := strings.TrimLeft(l, " "); t != "" {
			lead = len(l) - len(t)
			break
		}
	}
	if lead < 0 {
		return h
	}
	last, ci := h, -1
	for i := h + 1; i < len(e.lines); i++ {
		t := strings.TrimSuffix(e.lines[i], "\r")
		ind := len(t) - len(strings.TrimLeft(t, " "))
		switch {
		case ind == len(t):
		case ci < 0:
			ci, last = ind-lead, i
		case ind >= ci:
			last = i
		default:
			return last
		}
	}
	return last
}

func sameNodes(a, b []*yaml.Node) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Kind != b[i].Kind || a[i].Tag != b[i].Tag || a[i].Value != b[i].Value || !sameNodes(a[i].Content, b[i].Content) {
			return false
		}
	}
	return true
}

func (e *yamlEditor) leftoverErr() error {
	return fmt.Errorf("key %q: Conn3x can't tell where its value ends, and taking it out could leave part of it behind, so it left the file alone", e.c.Path)
}

// leftovers refuses a drop whose pair ended on line last when a line
// between it and the next node is part of a value, not a comment:
// taking such a line out of the file must change no data.
func (e *yamlEditor) leftovers(last int) error {
	next := len(e.lines)
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if l := n.Line - 1; n.Kind != yaml.DocumentNode && l > last && l < next {
			next = l
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	for _, d := range e.docs {
		walk(d)
	}
	// Every comment left is rewritten as a bare # at once: a real
	// comment changes no data; text of a value would. Anything else
	// before the next node is value text, unless it's a list dash alone,
	// which starts the next node, or the end of the document.
	var comments []int
	for i := last + 1; i < next; i++ {
		t := strings.TrimSpace(e.lines[i])
		switch {
		case t == "":
		case strings.HasPrefix(e.lines[i], "---") || strings.HasPrefix(e.lines[i], "..."):
			i = next
		case t == "-" || strings.HasPrefix(t, "- #") || strings.HasPrefix(t, "-\t#"):
			i = next
		case strings.HasPrefix(t, "#"):
			comments = append(comments, i)
		default:
			return e.leftoverErr()
		}
	}
	if len(comments) == 0 {
		return nil
	}
	var sb strings.Builder
	from := 0
	for _, i := range comments {
		at := e.starts[i] + strings.Index(e.lines[i], "#")
		sb.WriteString(e.b[from:at] + "#")
		from = e.lineEnd(i)
	}
	sb.WriteString(e.b[from:])
	if got, err := yamlDocs(sb.String()); err != nil || !sameNodes(got, e.docs) {
		return e.leftoverErr()
	}
	return nil
}

// drop takes the key at m.Content[i] out of mapping m, with its value.
func (e *yamlEditor) drop(m *yaml.Node, i int) (string, error) {
	k := m.Content[i]
	ks := e.offset(k)
	if m.Style&yaml.FlowStyle != 0 {
		valEnd := func(j int) (int, error) { return e.end(m.Content[j+1], e.offset(m.Content[j+1]), true) }
		switch {
		case i+2 < len(m.Content):
			return e.splice(ks, e.offset(m.Content[i+2]), ""), nil
		case i > 0:
			from, err := valEnd(i - 2)
			if err != nil {
				return "", err
			}
			to, err := valEnd(i)
			if err != nil {
				return "", err
			}
			return e.splice(from, to, ""), nil
		default:
			to, err := valEnd(i)
			if err != nil {
				return "", err
			}
			return e.splice(ks, to, ""), nil
		}
	}
	last, err := e.pairEnd(k, m.Content[i+1])
	if err != nil {
		return "", err
	}
	if err := e.leftovers(last); err != nil {
		return "", err
	}
	ownLine := strings.TrimLeft(e.b[e.starts[k.Line-1]:ks], " ") == ""
	switch {
	case len(m.Content) == 2:
		// The only key: the mapping stays, empty, as json_value leaves {}.
		return e.splice(ks, e.lineEnd(last), "{}"), nil
	case !ownLine && i+2 < len(m.Content) && last+1 < len(e.lines):
		// After a list dash: the line after the key's own lines moves up
		// beside the dash, so a comment above the next key stays.
		t := e.lines[last+1]
		return e.splice(ks, e.starts[last+1]+len(t)-len(strings.TrimLeft(t, " ")), ""), nil
	case last+1 < len(e.lines):
		return e.splice(e.starts[k.Line-1], e.starts[last+1], ""), nil
	default:
		// The last line of a file with no newline at its end: take the
		// newline before it instead.
		from := e.starts[k.Line-1]
		if from > 0 {
			from--
			if from > 0 && e.b[from-1] == '\r' {
				from--
			}
		}
		return e.splice(from, len(e.b), ""), nil
	}
}

// insert adds steps[n:] to mapping m, which lacks steps[n].key, after
// its last key, in m's style.
func (e *yamlEditor) insert(m *yaml.Node, steps []jsonStep, n int) (string, error) {
	if m.Style&yaml.FlowStyle != 0 {
		text, err := e.newKeys(steps, n, 0, true)
		if err != nil {
			return "", err
		}
		if len(m.Content) == 0 {
			at := e.offset(m) + 1
			return e.splice(at, at, text), nil
		}
		lv := m.Content[len(m.Content)-1]
		at, err := e.end(lv, e.offset(lv), true)
		if err != nil {
			return "", err
		}
		return e.splice(at, at, ", "+text), nil
	}
	lk := m.Content[len(m.Content)-2]
	text, err := e.newKeys(steps, n, lk.Column-1, false)
	if err != nil {
		return "", err
	}
	last, err := e.pairEnd(lk, m.Content[len(m.Content)-1])
	if err != nil {
		return "", err
	}
	at := e.lineEnd(last)
	return e.splice(at, at, e.nl+strings.Repeat(" ", lk.Column-1)+text), nil
}

// newKeys writes steps[n:] as new keys, the first at indent (which the
// caller writes), each one deeper made as a mapping: in block style, a
// key to a line, or in flow style, {key: value}.
func (e *yamlEditor) newKeys(steps []jsonStep, n, indent int, flow bool) (string, error) {
	for _, st := range steps[n:] {
		if st.index >= 0 {
			return "", fmt.Errorf("key %q: %q isn't there, and Conn3x doesn't make lists", e.c.Path, steps[n].key)
		}
	}
	val, err := yamlText(e.c.Value, nil, flow)
	if err != nil {
		return "", err
	}
	text := scalarText(steps[len(steps)-1].key, flow) + ": " + val
	for k := len(steps) - 2; k >= n; k-- {
		key := scalarText(steps[k].key, flow)
		if flow {
			text = key + ": {" + text + "}"
		} else {
			text = key + ":" + e.nl + strings.Repeat(" ", indent+2*(k-n+1)) + text
		}
	}
	return text, nil
}

// yamlText writes the JSON value v as YAML to go where old is, or a new
// key's value when old is nil: a scalar in old's quoting where it can
// be, a collection in flow style. Strings are always one quoted or plain
// scalar, so no value can add a line or a key of its own.
func yamlText(v string, old *yaml.Node, flow bool) (string, error) {
	dec := json.NewDecoder(strings.NewReader(v))
	dec.UseNumber()
	var sb strings.Builder
	if err := writeYAML(dec, &sb, old, flow); err != nil {
		return "", err
	}
	return sb.String(), nil
}

func writeYAML(dec *json.Decoder, sb *strings.Builder, old *yaml.Node, flow bool) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case json.Delim:
		closer := "]"
		if t == '{' {
			closer = "}"
		}
		sb.WriteString(string(t))
		for first := true; dec.More(); first = false {
			if !first {
				sb.WriteString(", ")
			}
			if t == '{' {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				sb.WriteString(scalarText(k.(string), true) + ": ")
			}
			if err := writeYAML(dec, sb, nil, true); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
		sb.WriteString(closer)
	case string:
		switch {
		case old != nil && old.Style&yaml.DoubleQuotedStyle != 0:
			sb.WriteString(strconv.Quote(t))
		case old != nil && old.Style&yaml.SingleQuotedStyle != 0 && strings.IndexFunc(t, func(r rune) bool { return !unicode.IsPrint(r) }) < 0:
			sb.WriteString("'" + strings.ReplaceAll(t, "'", "''") + "'")
		default:
			sb.WriteString(scalarText(t, flow))
		}
	case json.Number:
		sb.WriteString(yamlNumber(t.String()))
	case bool:
		sb.WriteString(strconv.FormatBool(t))
	case nil:
		sb.WriteString("null")
	}
	return nil
}

// scalarText is s as one YAML scalar: plain where yaml.v3 would write it
// plain on one line (and, in a flow collection, with nothing that ends a
// flow scalar), otherwise double-quoted. A plain = or << is quoted too:
// YAML 1.1 readers take them for the value and merge keys. strconv.Quote's escapes are all
// YAML escapes too.
func scalarText(s string, flow bool) string {
	out, err := yaml.Marshal(s)
	t := strings.TrimSuffix(string(out), "\n")
	if err != nil || t == "" || strings.ContainsAny(t, "\n\r") || strings.ContainsAny(t[:1], `|>'"`) ||
		t == "=" || t == "<<" || flow && (strings.ContainsAny(t, ",[]{}:#") || t[0] == '?') {
		return strconv.Quote(s)
	}
	return t
}

// changesOnlyItsValue checks out against content: the same documents,
// equal as data but for this value, which out must hold (or, absent, not).
func (c YAMLValue) changesOnlyItsValue(content, out string) error {
	steps, _ := (JSONValue{Path: c.Path}).steps()
	before, err := decodeDocs(content)
	if err != nil {
		return err
	}
	after, err := decodeDocs(out)
	if err != nil {
		return err
	}
	if len(before) == 0 {
		before = []any{nil}
	}
	if len(before) != len(after) {
		return fmt.Errorf("it would make %d documents of %d", len(after), len(before))
	}
	idx := 0
	if c.Document != nil {
		idx = *c.Document
	}
	if c.State == Absent {
		before[idx], err = setAny(before[idx], steps, nil, true)
	} else {
		got, ok := getAny(after[idx], steps)
		if !ok || !anyEqualsJSON(got, c.Value) {
			return errors.New("the value didn't read back as written")
		}
		before[idx], err = setAny(before[idx], steps, got, false)
	}
	if err != nil {
		return err
	}
	if !sameData(before, after) {
		return errors.New("other values would change too")
	}
	return nil
}

func decodeDocs(content string) ([]any, error) {
	docs, err := yamlDocs(content)
	if err != nil {
		return nil, err
	}
	out := make([]any, len(docs))
	for i, d := range docs {
		if err := decodeYAML(func() error { return d.Decode(&out[i]) }); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func getAny(v any, steps []jsonStep) (any, bool) {
	for _, st := range steps {
		switch x := v.(type) {
		case map[string]any:
			var ok bool
			if v, ok = x[st.key]; !ok || st.index >= 0 {
				return nil, false
			}
		case []any:
			if st.index < 0 || st.index >= len(x) {
				return nil, false
			}
			v = x[st.index]
		default:
			return nil, false
		}
	}
	return v, true
}

// setAny sets, or with drop takes out, the value at steps in v, making
// mappings on the way, as the edit does.
func setAny(v any, steps []jsonStep, val any, drop bool) (any, error) {
	if len(steps) == 0 {
		return val, nil
	}
	st := steps[0]
	if st.index >= 0 {
		x, ok := v.([]any)
		if !ok || st.index >= len(x) {
			return v, errors.New("a list on the way isn't there")
		}
		var err error
		x[st.index], err = setAny(x[st.index], steps[1:], val, drop)
		return v, err
	}
	if v == nil && !drop {
		v = map[string]any{}
	}
	x, ok := v.(map[string]any)
	if !ok {
		if drop {
			return v, nil
		}
		return v, errors.New("a mapping on the way has keys that aren't strings")
	}
	if drop && len(steps) == 1 {
		delete(x, st.key)
		return x, nil
	}
	if _, ok := x[st.key]; !ok && drop {
		return x, nil
	}
	var err error
	x[st.key], err = setAny(x[st.key], steps[1:], val, drop)
	return x, err
}

// sameData is reflect.DeepEqual, but with .nan equal to itself, so a NaN
// elsewhere in the file doesn't stop every edit.
func sameData(a, b any) bool {
	switch x := a.(type) {
	case float64:
		y, ok := b.(float64)
		return ok && (x == y || math.IsNaN(x) && math.IsNaN(y))
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !sameData(x[i], y[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			if w, ok := y[k]; !ok || !sameData(v, w) {
				return false
			}
		}
		return true
	case map[any]any:
		y, ok := b.(map[any]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			if w, ok := y[k]; !ok || !sameData(v, w) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(a, b)
}

// yamlNumber is a JSON number as YAML 1.1 readers, PyYAML among them,
// read it too: they take 1e5 for a string, and want a dot in the
// mantissa and a sign on the exponent, 1.0e+5.
func yamlNumber(s string) string {
	i := strings.IndexAny(s, "eE")
	if i < 0 {
		return s
	}
	m, x := s[:i], s[i+1:]
	if !strings.Contains(m, ".") {
		m += ".0"
	}
	if x[0] != '+' && x[0] != '-' {
		x = "+" + x
	}
	return m + "e" + x
}
