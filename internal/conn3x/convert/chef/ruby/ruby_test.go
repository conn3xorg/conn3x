// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package ruby

import (
	"fmt"
	"strings"
	"testing"
)

// dump writes a File as one line per statement, each with its line number,
// so a test can say what the reader made of a file at a glance.
func dump(f File) string {
	var b strings.Builder
	stmts(&b, f.Stmts, "")
	for _, r := range f.Refused {
		fmt.Fprintf(&b, "REFUSED %d: %s\n", r.Line, r.Why)
	}
	return b.String()
}

func stmts(b *strings.Builder, ss []Stmt, indent string) {
	for _, s := range ss {
		fmt.Fprintf(b, "%s%d: ", indent, s.Line)
		switch s.Kind {
		case Call:
			fmt.Fprintf(b, "%s(%s)", s.Name, values(s.Args))
			if s.Block {
				b.WriteString(" do\n")
				stmts(b, s.Body, indent+"  ")
				fmt.Fprintf(b, "%send", indent)
			}
		case Assign:
			if s.Node {
				b.WriteString("node.")
			}
			fmt.Fprintf(b, "%s%s = %s", s.Name, keys(s.Path), value(s.Value))
		case If:
			for i, br := range s.Branches {
				if i > 0 {
					b.WriteString(indent)
				}
				switch c := br.Cond; {
				case c == nil:
					b.WriteString("else")
				case c.Subject != nil:
					fmt.Fprintf(b, "when %s in (%s)", value(*c.Subject), values(c.Values))
				case c.Not:
					fmt.Fprintf(b, "unless %s(%s)", c.Func, values(c.Values))
				case i > 0:
					fmt.Fprintf(b, "elsif %s(%s)", c.Func, values(c.Values))
				default:
					fmt.Fprintf(b, "if %s(%s)", c.Func, values(c.Values))
				}
				b.WriteString("\n")
				stmts(b, br.Body, indent+"  ")
			}
			fmt.Fprintf(b, "%send", indent)
		case Refused:
			fmt.Fprintf(b, "REFUSED %s: %s", s.Name, s.Why)
		}
		b.WriteString("\n")
	}
}

func values(vs []Value) string {
	var out []string
	for _, v := range vs {
		out = append(out, value(v))
	}
	return strings.Join(out, ", ")
}

func keys(vs []Value) string {
	var b strings.Builder
	for _, v := range vs {
		fmt.Fprintf(&b, "[%s]", value(v))
	}
	return b.String()
}

func value(v Value) string {
	switch v.Kind {
	case String:
		if v.Parts == nil {
			return fmt.Sprintf("%q", v.Str)
		}
		var out []string
		for _, p := range v.Parts {
			out = append(out, value(p))
		}
		return "interp(" + strings.Join(out, " ") + ")"
	case Symbol:
		return ":" + v.Str
	case Int:
		return fmt.Sprintf("%d", v.Int)
	case Bool:
		return fmt.Sprint(v.Bool)
	case Nil:
		return "nil"
	case Array:
		return "[" + values(v.Items) + "]"
	case Hash:
		var out []string
		for i := range v.Keys {
			out = append(out, value(v.Keys[i])+" => "+value(v.Items[i]))
		}
		return "{" + strings.Join(out, ", ") + "}"
	case NodeRead:
		if v.Dig {
			return "node.dig(" + values(v.Path) + ")"
		}
		return "node" + keys(v.Path)
	case DataBag:
		return "data_bag_item(" + values(v.Items) + ")" + keys(v.Path)
	}
	return "?"
}

// TestRead holds one case per construct the reader takes, and one per
// way it refuses, with what each reads as.
func TestRead(t *testing.T) {
	for _, c := range readCases {
		t.Run(c.name, func(t *testing.T) {
			got := strings.TrimSuffix(dump(Read(c.src)), "\n")
			if got != c.want {
				t.Errorf("Read(%q):\ngot:\n%s\nwant:\n%s", c.src, got, c.want)
			}
		})
	}
}

// readCases are TestRead's, and FuzzRead's seeds.
var readCases = []struct{ name, src, want string }{
	// Resource calls, with and without blocks.
	{"call", "package 'nginx'\n", `1: package("nginx")`},
	{"call parens", "package('nginx')", `1: package("nginx")`},
	{"call no args", "foo\n", `1: foo()`},
	{"block", "template '/etc/x' do\n  source 'x.erb'\n  mode '0644'\nend\n",
		"1: template(\"/etc/x\") do\n  2: source(\"x.erb\")\n  3: mode(\"0644\")\nend"},
	{"block one line", "service 'x' do action :start end", "1: service(\"x\") do\n  1: action(:start)\nend"},
	{"empty block", "service 'x' do\nend", "1: service(\"x\") do\nend"},
	{"semicolons", "package 'a'; package 'b'", "1: package(\"a\")\n1: package(\"b\")"},
	{"comments", "# top\npackage 'a' # trailing\n=begin\npackage 'x'\n=end\npackage 'b'\n", "2: package(\"a\")\n6: package(\"b\")"},
	{"begin at start", "=begin\nx\n=end\npackage 'b'", `4: package("b")`},
	{"__END__", "package 'a'\n__END__\nanything } at all\n", `1: package("a")`},
	{"continued args", "notifies :restart,\n  'service[x]',\n  :delayed\n", `1: notifies(:restart, "service[x]", :delayed)`},
	{"backslash newline", "package \\\n  'a'", `1: package("a")`},

	// Literals.
	{"single quotes", `x 'a\'b\\c\d'`, `1: x("a'b\\c\\d")`},
	{"double quotes", `x "a\tb\n\"\\\#{x}#y"`, `1: x("a\tb\n\"\\#{x}#y")`},
	{"empty strings", `x '', ""`, `1: x("", "")`},
	{"symbols", "action [:enable, :start]", `1: action([:enable, :start])`},
	{"integers", "x 80, -1, 1_000, 0, 0644, 0_644, -0644", `1: x(80, -1, 1000, 0, 420, 420, -420)`},
	{"literals", "x true, false, nil", `1: x(true, false, nil)`},
	{"words", "package %w(git curl\n  vim)", `1: package(["git", "curl", "vim"])`},
	{"words brackets", "x %w[a (b) c], %w{d}", `1: x(["a", "(b)", "c"], ["d"])`},
	{"arrays", "x [1, [2, 'a'],\n  3,\n]", `1: x([1, [2, "a"], 3])`},
	{"hash rockets", "x({ 'a' => 1, :b => [2] })", `1: x({"a" => 1, :b => [2]})`},
	{"hash labels", "x({a: 1,\n  b: 'c'})", `1: x({:a => 1, :b => "c"})`},
	{"trailing pairs", "only_if 'cmd', user: 'app', 'cwd' => '/'", `1: only_if("cmd", {:user => "app", "cwd" => "/"})`},
	{"empty containers", "x [], {}", "1: x([], {})"},

	// Node reads.
	{"node read", "x node['nginx']['port']", `1: x(node["nginx"]["port"])`},
	{"node symbols", "x node[:nginx][:port]", `1: x(node[:nginx][:port])`},
	{"node dig", "x node.dig('a', :b)", `1: x(node.dig("a", :b))`},
	{"interpolation", `x "#{node['a']}/bin and #{node[:b]}"`, `1: x(interp(node["a"] "/bin and " node[:b]))`},
	{"variables", "variables(workers: node['nginx']['workers'])", `1: variables({:workers => node["nginx"]["workers"]})`},

	// Notifications and guards are calls like any other.
	{"notifies", "service 'x' do\n  notifies :restart, 'service[nginx]', :delayed\n  subscribes :reload, 'template[/x]'\nend",
		"1: service(\"x\") do\n  2: notifies(:restart, \"service[nginx]\", :delayed)\n  3: subscribes(:reload, \"template[/x]\")\nend"},
	{"string guards", "execute 'x' do\n  not_if 'test -f /x'\n  only_if 'cmd', user: 'app'\nend",
		"1: execute(\"x\") do\n  2: not_if(\"test -f /x\")\n  3: only_if(\"cmd\", {:user => \"app\"})\nend"},

	// Includes and metadata.rb are calls too.
	{"include", "include_recipe 'nginx::conf'", `1: include_recipe("nginx::conf")`},
	{"metadata", "name 'nginx'\nversion '1.2.0'\ndepends 'apt', '>= 7.0'\n", "1: name(\"nginx\")\n2: version(\"1.2.0\")\n3: depends(\"apt\", \">= 7.0\")"},
	{"role", "run_list 'recipe[a]', 'role[b]'\ndefault_attributes 'a' => { 'b' => 1 }\nenv_run_lists 'prod' => ['recipe[a]']",
		"1: run_list(\"recipe[a]\", \"role[b]\")\n2: default_attributes({\"a\" => {\"b\" => 1}})\n3: env_run_lists({\"prod\" => [\"recipe[a]\"]})"},

	// Platform branches.
	{"if", "if platform_family?('debian')\n  package 'a'\nend", "1: if platform_family?(\"debian\")\n  2: package(\"a\")\nend"},
	{"if elsif else", "if platform_family?('debian', 'ubuntu') then package 'a'\nelsif platform?('rocky')\n  package 'b'\nelse\n  package 'c'\nend",
		"1: if platform_family?(\"debian\", \"ubuntu\")\n  1: package(\"a\")\nelsif platform?(\"rocky\")\n  3: package(\"b\")\nelse\n  5: package(\"c\")\nend"},
	{"unless", "unless platform? 'ubuntu'\n  package 'a'\nelse\n  package 'b'\nend", "1: unless platform?(\"ubuntu\")\n  2: package(\"a\")\nelse\n  4: package(\"b\")\nend"},
	{"case", "case node['platform_family']\nwhen 'rhel', 'fedora'\n  package 'a'\nwhen 'debian' then package 'b'\nelse\n  package 'c'\nend",
		"1: when node[\"platform_family\"] in (\"rhel\", \"fedora\")\n  3: package(\"a\")\nwhen node[\"platform_family\"] in (\"debian\")\n  4: package(\"b\")\nelse\n  6: package(\"c\")\nend"},
	{"nested if", "if platform?('a')\n  if platform?('b')\n    package 'x'\n  end\nend", "1: if platform?(\"a\")\n  2: if platform?(\"b\")\n    3: package(\"x\")\n  end\nend"},

	// Attributes.
	{"attribute file", "default['nginx']['port'] = 80\nforce_default[:a] = 'b'\nnormal['a'] = []\noverride['a']['b'] =\n  node['c']\nforce_override['x'] = { 'y' => true }",
		"1: default[\"nginx\"][\"port\"] = 80\n2: force_default[:a] = \"b\"\n3: normal[\"a\"] = []\n4: override[\"a\"][\"b\"] = node[\"c\"]\n6: force_override[\"x\"] = {\"y\" => true}"},
	{"recipe attribute", "node.default['x']['y'] = 'z'", `1: node.default["x"]["y"] = "z"`},
	{"data bag", "x data_bag_item('users', 'deploy')['shell']", `1: x(data_bag_item("users", "deploy")["shell"])`},
	{"whole data bag item", "x data_bag_item('users', 'deploy')", `1: x(data_bag_item("users", "deploy"))`},

	// Inside a block, what the reader can't settle refuses that
	// statement, naming it, and the rest reads on.
	{"block guard", "file '/x' do\n  not_if { ::File.exist?('/x') }\n  mode '0644'\nend",
		"1: file(\"/x\") do\n  2: REFUSED not_if: passes not_if a { } block, which is Ruby the converter doesn't run\n  3: mode(\"0644\")\nend"},
	{"lazy", "file '/x' do\n  content lazy { 'x' }\nend", "1: file(\"/x\") do\n  2: REFUSED content: reads lazy, a local variable or method call\nend"},
	{"local in block", "file '/x' do\n  owner user\nend", "1: file(\"/x\") do\n  2: REFUSED owner: reads user, a local variable or method call\nend"},
	{"ruby_block", "ruby_block 'x' do\n  block do\n    puts 'hi'\n  end\n  action :run\nend",
		"1: ruby_block(\"x\") do\n  2: REFUSED block: passes block a do block, which is Ruby the converter doesn't run\n  5: action(:run)\nend"},
	{"heredoc in block", "bash 'x' do\n  code <<-EOH\n    end; do if '\n  EOH\n  user 'root'\nend",
		"1: bash(\"x\") do\n  2: REFUSED code: has a heredoc string\n  5: user(\"root\")\nend"},
	{"squiggly heredoc", "bash 'x' do\n  code <<~'EOH'\n    \"\n    EOH\nend", "1: bash(\"x\") do\n  2: REFUSED code: has a heredoc string\nend"},
	{"if in block", "file '/x' do\n  if platform?('a')\n    mode '0644'\n  end\n  owner 'root'\nend",
		"1: file(\"/x\") do\n  2: REFUSED : uses Ruby's if\n  5: owner(\"root\")\nend"},
	{"method on value", "file '/x' do\n  content ['a'].join(',')\nend", "1: file(\"/x\") do\n  2: REFUSED content: has `.` after the statement\nend"},
	{"interpolated local", "file \"/x\" do\n  path \"#{dir}/x\"\nend", "1: file(\"/x\") do\n  2: REFUSED path: interpolates something other than a node attribute in a string\nend"},
	{"escape", "x \"\\u00e9\"", "REFUSED 1: has the escape \\u in a string"},
	{"ivar interpolation", "x \"#@x\"", "REFUSED 1: interpolates @ in a string"},
	{"float", "x 1.5", "REFUSED 1: has the number 1.5; the reader takes decimal and 0-prefixed octal integers"},
	{"bad octal", "x 08", "REFUSED 1: has the number 08; the reader takes decimal and 0-prefixed octal integers"},
	{"hex", "x 0x1F", "REFUSED 1: has the number 0x1F; the reader takes decimal and 0-prefixed octal integers"},
	{"too large", "x 99999999999999999999", "REFUSED 1: has the number 99999999999999999999, which is too large"},
	{"modifier if", "package 'a' if platform?('b')\npackage 'c'", "2: package(\"c\")\nREFUSED 1: has `if` after the statement"},
	{"node method", "x node.run_state", "REFUSED 1: calls node.run_state"},
	{"node set", "node.set['a'] = 1", "REFUSED 1: calls .set on `node`"},
	{"or-assign", "default['a'] ||= 1", "REFUSED 1: has `||=` after default[...], not ="},
	{"attr by variable", "default[x] = 1", "REFUSED 1: reads x, a local variable or method call"},
	{"encrypted bag", "x data_bag_item('a', 'b', secret)", "REFUSED 1: reads secret, a local variable or method call"},
	{"bag 3 args", "x data_bag_item('a', 'b', 'c')", "REFUSED 1: calls data_bag_item with 3 arguments; a plain item takes 2"},
	{"space paren", "package ('a')", "REFUSED 1: puts a space between package and ("},
	{"block args", "x 'a' do |r|\n  y 1\nend\npackage 'b'", "4: package(\"b\")\nREFUSED 1: passes x a block that takes arguments"},
	{"positional after pairs", "x a: 1, 2", "REFUSED 1: passes an argument after k: v pairs"},
	{"quoted symbol", "x :\"a\"", "REFUSED 1: has a quoted symbol"},
	{"percent q", "x %q(a)", "REFUSED 1: has a %q literal"},
	{"words backslash", `x %w(a\ b)`, "REFUSED 1: has a %w literal with a backslash"},
	{"backquotes", "x `ls`", "REFUSED 1: runs a shell command in backquotes"},

	// Outside a block, what the reader can't settle refuses the file,
	// and the statements around it still read, to be counted.
	{"local var", "pkgs = %w(a b)\npackage 'c'", "2: package(\"c\")\nREFUSED 1: assigns the local variable pkgs"},
	{"each", "%w(git curl).each do |p|\n  package p\nend\npackage 'c'", "4: package(\"c\")\nREFUSED 1: calls .each on a %w list"},
	{"each on node", "node['users'].each do |u|\n  user u\nend\npackage 'c'", "4: package(\"c\")\nREFUSED 1: uses node[...] as a statement, not a value"},
	{"run_action", "package 'a' do\n  action :nothing\nend.run_action(:install)\npackage 'c'", "4: package(\"c\")\nREFUSED 3: has `.` after the statement"},
	{"search", "search(:node, 'role:web').each do |n|\n  x n\nend", "REFUSED 1: has `.` after the statement"},
	{"constant", "Chef::Log.info('x')\npackage 'c'", "2: package(\"c\")\nREFUSED 1: uses the Ruby constant Chef"},
	{"def", "def x\n  1\nend\npackage 'c'", "4: package(\"c\")\nREFUSED 1: uses Ruby's def"},
	{"while do", "while x do\n  y\nend\npackage 'c'", "4: package(\"c\")\nREFUSED 1: uses Ruby's while"},
	{"other test", "if node['a'] == 'b'\n  package 'x'\nend\npackage 'c'", "4: package(\"c\")\nREFUSED 1: tests `node`; the reader takes platform_family?, platform? and case on a node attribute"},
	{"and test", "if platform?('a') && platform?('b')\n  package 'x'\nend", "REFUSED 1: has `&&` after its test"},
	{"refusal in branch", "if platform?('a')\n  x = 1\n  package 'b'\nend", "1: if platform?(\"a\")\n  3: package(\"b\")\nend\nREFUSED 2: assigns the local variable x"},
	{"case on local", "case x\nwhen 'a'\nend", "REFUSED 1: has a case on `x`; the reader takes a case on a node attribute"},
	{"case regexp", "case node['a']\nwhen /x/\n  package 'y'\nend\npackage 'c'", "5: package(\"c\")\nREFUSED 2: has a regular expression"},
	{"regexp not division", "x = y =~ /'/\npackage 'c'", "2: package(\"c\")\nREFUSED 1: assigns the local variable x"},
	{"heredoc top", "x <<EOH\nend end\nEOH\npackage 'c'", "4: package(\"c\")\nREFUSED 1: has a heredoc string"},
	{"two heredocs", "x <<-A, <<-B\nend\n  A\n'\n  B\npackage 'c'", "6: package(\"c\")\nREFUSED 1: has a heredoc string"},
	{"stray end", "package 'a'\nend\npackage 'b'", "1: package(\"a\")\nREFUSED 2: has `end` with nothing open"},

	// What stops the reader.
	{"no end", "package 'a' do\n  action :x\n", "REFUSED 1: has a do with no end; the end of the file comes first"},
	{"if no end", "if platform?('a')\n  package 'x'\n", "REFUSED 1: has an if with no end; the end of the file comes first"},
	{"unclosed string", "package 'a\n", "REFUSED 1: has a string that doesn't close"},
	{"unclosed heredoc", "x <<EOH\nfoo\n", "REFUSED 1: has a heredoc whose EOH never comes"},
	{"unclosed interp", `x "#{node['a']`, "REFUSED 1: has a #{ that doesn't close"},
	{"unclosed begin", "=begin\nx", "REFUSED 1: has an =begin with no =end"},
	{"unclosed bracket in skip", "x = [\npackage 'a'\n", "REFUSED 1: assigns the local variable x\nREFUSED 3: has a block or bracket that doesn't close"},
	{"byte order mark", "\ufeffpackage 'a'", `1: package("a")`},
	{"not begin", "=beginning\n", "REFUSED 1: starts with `=`"},
	{"CRLF", "package 'a'\r\nservice 'b' do\r\n  action :start\r\nend\r\n", "1: package(\"a\")\n2: service(\"b\") do\n  3: action(:start)\nend"},
}

// TestLimits checks the bounds that keep a hostile file cheap to read.
func TestLimits(t *testing.T) {
	big := strings.Repeat("#", maxSize+1)
	if got := dump(Read(big)); !strings.Contains(got, "is larger than") {
		t.Errorf("oversized file: %s", got)
	}
	deep := strings.Repeat("[", 10000) + strings.Repeat("]", 10000)
	if got := dump(Read("x " + deep)); !strings.Contains(got, "nests deeper than 64 levels") {
		t.Errorf("deep list: %s", got)
	}
	interp := "x " + strings.Repeat(`"#{`, 1000) + strings.Repeat(`}"`, 1000)
	if got := dump(Read(interp)); !strings.Contains(got, "nests deeper than 64 levels") {
		t.Errorf("deep interpolation: %s", got)
	}
	blocks := strings.Repeat("if platform?('a')\n", 1000) + strings.Repeat("end\n", 1000)
	if got := dump(Read(blocks)); !strings.Contains(got, "nests deeper than 64 levels") {
		t.Errorf("deep ifs: %s", got)
	}
}
