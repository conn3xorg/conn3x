package ansible

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// cacheOnly reports whether a task only refreshes the package lists, as
// apt: update_cache=yes does. Conn3x refreshes them itself after writing a
// repository and when a package isn't found, so such a task has nothing to
// convert into, whatever its when says.
func cacheOnly(t map[string]*yaml.Node) bool {
	mod, args := moduleOf(t)
	switch mod {
	case "apt", "yum", "dnf", "dnf5", "package":
	default:
		return false
	}
	for k := range t {
		// Without notify or register, nothing reads its changed_when.
		if keywords[k] && k != "name" && k != "when" && k != "tags" && k != "changed_when" {
			return false
		}
	}
	if b, ok := yamlBool(args["update_cache"]); !ok || !b {
		return false
	}
	for k := range args {
		if k != "update_cache" && k != "cache_valid_time" && k != "_raw" {
			return false
		}
	}
	return true
}

// roleFile is one of a role's files, by its path in the role.
type roleFile struct{ rel, text string }

// roleFiles is every file in the role but .git, in path order, less the
// task files only a never-run include names: nothing in them runs, so
// what they register or read doesn't count.
func (c *converter) roleFiles() []roleFile {
	if !c.filesRead {
		c.filesRead = true
		_ = filepath.WalkDir(c.dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				if d != nil && d.IsDir() && d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if b, err := os.ReadFile(p); err == nil {
				rel, _ := filepath.Rel(c.dir, p)
				c.files = append(c.files, roleFile{filepath.ToSlash(rel), string(b)})
			}
			return nil
		})
	}
	var out []roleFile
	for _, f := range c.files {
		if !c.neverRun[f.rel] {
			out = append(out, f)
		}
	}
	return out
}

// findUnreadRegisters records the tasks whose register nothing in the role
// reads: no task, handler or template names it, other than a cacheOnly
// task's when, which is dropped, and a debug task's var, which is dropped
// too and prints a placeholder for what's undefined (debug.py's
// var_behavior). register then changes nothing a circuit would do, so it
// doesn't stop the task converting. It records too the names that are read
// only as R is changed or R.changed, which applyTimeWhen turns into triggers
// on the registering task's step, and puts a get_url's dest in place of
// R.dest where that's what Ansible returns. For any other register it
// records where it's read, in registerWhy.
func (c *converter) findUnreadRegisters(tasks []taskAt) {
	c.unreadRegister = map[*yaml.Node]bool{}
	c.changedOnly = map[string]bool{}
	c.registerWhy = map[*yaml.Node]string{}
	c.registeredAt = map[string]string{}
	for _, t := range tasks {
		if name := scalar(mapping(t.node)["register"]); name != "" && c.registeredAt[name] == "" {
			c.registeredAt[name] = fmt.Sprintf("%s line %d", t.file, t.node.Line)
		}
	}
	if c.role == nil {
		return
	}
	// A file that only a never-run include names has no tasks here.
	for _, t := range tasks {
		delete(c.neverRun, t.file)
	}
	var text strings.Builder
	for _, f := range c.roleFiles() {
		text.WriteString(f.text)
		text.WriteByte('\n')
	}
	all := text.String()
	for _, t := range tasks {
		m := mapping(t.node)
		name := scalar(m["register"])
		if !identifier.MatchString(name) {
			continue
		}
		word := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
		registers := len(regexp.MustCompile(`register:\s*["']?`+regexp.QuoteMeta(name)+`\b`).FindAllStringIndex(all, -1))
		reads := len(word.FindAllStringIndex(all, -1)) - registers
		changedRead := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `(?: is changed\b|\.changed\b)`)
		changed := len(changedRead.FindAllStringIndex(all, -1))
		// A file imported twice is in tasks twice; its text is in all once.
		seen := map[string]bool{}
		for _, o := range tasks {
			at := fmt.Sprintf("%s:%d", o.file, o.node.Line)
			om := mapping(o.node)
			if seen[at] {
				continue
			}
			seen[at] = true
			if cacheOnly(om) && om["when"] != nil {
				reads -= len(word.FindAllStringIndex(nodeText(om["when"]), -1))
				changed -= len(changedRead.FindAllStringIndex(nodeText(om["when"]), -1))
			}
			if mod, args := moduleOf(om); mod == "debug" && o.reason == "" {
				reads -= len(word.FindAllStringIndex(nodeText(args["var"]), -1))
			}
			// A task's own changed_when, until and failed_when read only
			// its own result, and each converts or stays for review by
			// itself; that holds for every task that registers the name.
			if scalar(om["register"]) == name {
				for _, k := range []string{"changed_when", "until", "failed_when"} {
					reads -= len(word.FindAllStringIndex(nodeText(om[k]), -1))
				}
			}
		}
		switch {
		case reads <= 0:
			c.unreadRegister[t.node] = true
		case reads == changed && registers == 1 && !probeShaped(m):
			c.changedOnly[name] = true
		case probeShaped(m):
			// A probe's reads are findProbes'.
		default:
			if ok, why := c.destRead(t, tasks, name, reads, registers); ok {
				c.unreadRegister[t.node] = true
			} else if why != "" {
				c.registerWhy[t.node] = why
			} else {
				c.registerWhy[t.node] = c.readsWhy(name, t.file, t.node.Line)
			}
		}
	}
}

// destRead puts a get_url task's dest in place of each {{ R.dest }} in the
// tasks after it, where those are all the role's reads of R, and reports
// ok. get_url returns dest as its argument, after the expanduser and
// expandvars every path argument gets, unless dest is a directory: then it
// joins the file name the server or the URL gives (get_url.py, main: result
// dest=dest, and dest_is_dir). why says why it can't, when it's that read.
func (c *converter) destRead(t taskAt, tasks []taskAt, name string, reads, registers int) (ok bool, why string) {
	m := mapping(t.node)
	mod, args := moduleOf(m)
	if mod != "get_url" || registers != 1 {
		return false, ""
	}
	dest := scalar(args["dest"])
	read := regexp.MustCompile(`\{\{\s*` + regexp.QuoteMeta(name) + `\.dest\s*\}\}`)
	var at []int // the lines of the reads, in t's file
	for _, f := range c.roleFiles() {
		for i, l := range strings.Split(f.text, "\n") {
			if f.rel == t.file {
				for range read.FindAllStringIndex(l, -1) {
					at = append(at, i+1)
				}
			}
		}
	}
	if len(at) != reads {
		return false, ""
	}
	where := fmt.Sprintf("registers %s, which %s line %d reads as %s.dest; ", name, t.file, at[0], name)
	switch {
	case slices.ContainsFunc(at, func(l int) bool { return l <= t.node.Line }):
		return false, where + "that read comes before this task, which hasn't registered it yet"
	case strings.Contains(dest, "{"):
		return false, where + fmt.Sprintf("get_url returns there the file it saved, and dest %q comes from a variable that could name a directory, where the file's name comes from the server or the URL, known only once it downloads", dest)
	case strings.HasSuffix(dest, "/"):
		return false, where + fmt.Sprintf("get_url returns there the file it saved, and dest %q ends in /, so it's a directory, where the file's name comes from the server or the URL, known only once it downloads", dest)
	case strings.ContainsAny(dest, "~$"):
		return false, where + fmt.Sprintf("get_url returns there its dest with ~ and $ expanded on the host, and %q has one", dest)
	case dest == "":
		return false, where + "this task sets no dest"
	}
	// Where the task fails or is skipped, R has no dest and Ansible stops at
	// the read, where the path would be read regardless. A when every
	// reader has too, such as a family include's, skips them together.
	for _, k := range []string{"loop", "ignore_errors", "failed_when", "check_mode", "delegate_to", "until"} {
		if m[k] != nil {
			return false, where + "it sets " + k + ", and where get_url doesn't run or fails, " + name + " has no dest and Ansible stops at the read"
		}
	}
	if k := firstKey(m, "with_"); k != "" || t.kind != "" || t.group != nil {
		return false, ""
	}
	conds := whenConds(m["when"])
	for _, o := range tasks {
		if o.file == t.file && read.MatchString(nodeText(o.node)) {
			if have := whenConds(mapping(o.node)["when"]); slices.ContainsFunc(conds, func(c string) bool { return !slices.Contains(have, c) }) {
				return false, where + fmt.Sprintf("it has a when that the task at line %d doesn't, and where get_url is skipped, %s has no dest and Ansible stops at the read", o.node.Line, name)
			}
		}
	}
	if c.role.dests == nil {
		c.role.dests = map[*regexp.Regexp]string{}
	}
	c.role.dests[read] = dest
	return true, ""
}

// whenConds is a when's conditions, each with its spacing evened out. A
// quote left open keeps its text, which matches only itself.
func whenConds(w *yaml.Node) []string {
	var out []string
	for _, c := range append(seq(w), w) {
		if c != nil && c.Kind == yaml.ScalarNode {
			if s, _ := squash(c.Value); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// firstKey is m's first key with the prefix, or "".
func firstKey(m map[string]*yaml.Node, prefix string) string {
	for _, k := range sortedKeys(m) {
		if strings.HasPrefix(k, prefix) {
			return k
		}
	}
	return ""
}

// readsWhy says where in the role a register is first read in a way the
// converter can't follow, as what, and why, for a task at file:line that
// registers it; "" when it finds none. R is changed or R.changed in a when
// is followed, so it's passed over: what stops it then is another task
// that registers R too.
func (c *converter) readsWhy(name, file string, line int) string {
	if c.role == nil || !identifier.MatchString(name) {
		return ""
	}
	word := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`)
	form := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `(?:\.\w+|\[\s*['"]\w+['"]\s*\])*(?:\s+is\s+(?:not\s+)?\w+)?`)
	changed := regexp.MustCompile(`^` + regexp.QuoteMeta(name) + `(?: is changed|\.changed)$`)
	register := regexp.MustCompile(`register:\s*["']?` + regexp.QuoteMeta(name) + `\b`)
	again := ""
	for _, f := range c.roleFiles() {
		var doc yaml.Node
		yml := strings.HasSuffix(f.rel, ".yml") || strings.HasSuffix(f.rel, ".yaml")
		if yml && yaml.Unmarshal([]byte(f.text), &doc) != nil {
			yml = false
		}
		for i, l := range strings.Split(f.text, "\n") {
			at := fmt.Sprintf("%s line %d", f.rel, i+1)
			if register.MatchString(l) && again == "" && (f.rel != file || registerOf(&doc, i+1) != line) {
				again = at
			}
			if !word.MatchString(register.ReplaceAllString(l, "")) {
				continue
			}
			var forms []string
			for _, x := range form.FindAllString(l, -1) {
				if !slices.Contains(forms, x) {
					forms = append(forms, x)
				}
			}
			var where, tail string
			switch {
			case strings.HasPrefix(f.rel, "templates/"):
				where, tail = "in a template", "a template's text is fixed when Conn3x plans, before any step has changed the host"
			case !yml:
				return fmt.Sprintf("registers %s, which %s names too, and the converter can't tell that from a read", name, at)
			default:
				task, key := taskAtLine(&doc, i+1, word)
				tm := mapping(task)
				mod, args := moduleOf(tm)
				switch {
				case task == nil:
					return fmt.Sprintf("registers %s, which %s names outside a task, and the converter can't tell that from a read", name, at)
				case f.rel == file && task.Line == line,
					cacheOnly(tm) && key == "when",
					mod == "debug" && args["var"] != nil:
					continue // see findUnreadRegisters
				case mod == "set_fact":
					where, tail = "inside a set_fact", "a set_fact's value is fixed when Conn3x plans, before any step has changed the host"
				case key == "when":
					if !slices.ContainsFunc(forms, func(x string) bool { return !changed.MatchString(x) }) {
						continue
					}
					where, tail = "in a when", "the converter follows a register in a when only as "+name+" is changed or "+name+".changed, unless its task is a probe: a stat, or a command with changed_when: false"
				case key == "loop" || strings.HasPrefix(key, "with_"):
					where, tail = "in a loop", "a loop's items are fixed when Conn3x plans, before any step has changed the host"
					if slices.ContainsFunc(forms, func(x string) bool { return strings.HasSuffix(x, ".results") }) {
						tail = "results holds each loop item's result, which the converter doesn't keep for a step to loop over"
					}
				case keywords[key]:
					where, tail = "in a "+mod+" task's "+key, "the converter follows a register only in a when"
				default:
					where, tail = "in the arguments of a "+mod+" task", "a step's arguments are fixed when Conn3x plans, before any step has changed the host"
				}
			}
			return fmt.Sprintf("registers %s, which %s reads as %s %s; %s", name, at, strings.Join(forms, " and "), where, tail)
		}
	}
	if again != "" {
		return fmt.Sprintf("registers %s, which %s registers too, and the converter follows whether %s changed only where one task registers it", name, again, name)
	}
	return ""
}

// registerOf is the line of the task whose register is at line, or 0.
func registerOf(doc *yaml.Node, line int) int {
	task, key := taskAtLine(doc, line, regexp.MustCompile(`.`))
	if task == nil || key != "register" {
		return 0
	}
	return task.Line
}

// taskAtLine finds, under n, the scalar naming word that line falls in, the
// last to start at or before it, and returns the task mapping it's in and
// the task's key it's under.
func taskAtLine(n *yaml.Node, line int, word *regexp.Regexp) (task *yaml.Node, key string) {
	best := 0
	var walk func(n, in *yaml.Node, under string)
	walk = func(n, in *yaml.Node, under string) {
		switch n.Kind {
		case yaml.DocumentNode:
			for _, k := range n.Content {
				walk(k, in, under)
			}
		case yaml.SequenceNode:
			for _, k := range n.Content {
				if k.Kind == yaml.MappingNode {
					walk(k, k, "")
				} else {
					walk(k, in, under)
				}
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := under
				if n == in {
					k = n.Content[i].Value
				}
				walk(n.Content[i+1], in, k)
			}
		case yaml.ScalarNode:
			if n.Line <= line && n.Line >= best && word.MatchString(n.Value) {
				best, task, key = n.Line, in, under
			}
		}
	}
	walk(n, nil, "")
	return task, key
}

// nodeText is every scalar under n, one per line.
func nodeText(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	if n.Kind == yaml.ScalarNode {
		return n.Value + "\n"
	}
	var b strings.Builder
	for _, k := range n.Content {
		b.WriteString(nodeText(k))
	}
	return b.String()
}
