# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# The oracle oracle_test.go asks about each file it's sent. Ruby has two
# parsers: Prism, the default from Ruby 3.4, and parse.y, which Ripper
# uses and which Ruby 3.1 to 3.3 run. For each file this says whether both
# parse it, whether they see the same statements, and Prism's view of
# them: each call, attribute assignment and if, unless or case, with its
# line, its arguments' values as Ruby decodes them, and the statements in
# its block or branches. A file comes on stdin as its length in bytes on
# a line, then the bytes, and gets one JSON line back. Nothing is run.
#
# Needs Ruby 3.3 or later, for Prism.
require 'ripper'
require 'prism'
require 'json'

$stdout.sync = true

LEVELS = %i[default force_default normal override force_override].freeze

def other(what)
  { other: what.to_s }
end

def args(call)
  (call.arguments&.arguments || []).map { |a| val(a) }
end

# merge joins literal pieces of an interpolated string, as the reader
# keeps them, and drops empty ones.
def merge(parts)
  parts.each_with_object([]) do |p, out|
    if p.key?(:s) && out.last&.key?(:s)
      out[-1] = { s: out.last[:s] + p[:s] }
    elsif !(p.key?(:s) && p[:s].empty?)
      out << p
    end
  end
end

def val(n)
  case n
  when Prism::StringNode then { s: n.unescaped }
  when Prism::InterpolatedStringNode
    parts = merge(n.parts.map do |p|
      next val(p) unless p.is_a?(Prism::EmbeddedStatementsNode)

      body = p.statements&.body || []
      body.size == 1 ? val(body[0]) : other('embedded')
    end)
    # Prism gives a <<~ heredoc as a piece per line, even with nothing
    # interpolated; that's one plain string, as the reader has it.
    if parts.all? { |p| p.key?(:s) } && n.parts.none? { |p| p.is_a?(Prism::EmbeddedStatementsNode) }
      { s: parts.map { |p| p[:s] }.join }
    else
      { i: parts }
    end
  when Prism::SymbolNode then { sym: n.unescaped }
  when Prism::IntegerNode then { int: n.value.to_s }
  when Prism::TrueNode then { b: true }
  when Prism::FalseNode then { b: false }
  when Prism::NilNode then { nil: true }
  when Prism::ArrayNode then { a: n.elements.map { |e| val(e) } }
  when Prism::HashNode, Prism::KeywordHashNode
    { h: n.elements.map { |e| e.is_a?(Prism::AssocNode) ? [val(e.key), val(e.value)] : [other(e.class), nil] } }
  when Prism::CallNode then read(n)
  when Prism::LocalVariableReadNode then { local: n.name.to_s }
  else other(n.class)
  end
end

# each is a loop, LIST.each do |x| ... end, or nil.
def each(n)
  return nil unless n.name == :each && n.call_operator == '.' && n.receiver.is_a?(Prism::ArrayNode) && n.arguments.nil? &&
                    n.block.is_a?(Prism::BlockNode)

  ps = n.block.parameters&.parameters
  return nil unless ps && ps.requireds.size == 1 && ps.requireds[0].is_a?(Prism::RequiredParameterNode) &&
                    ps.optionals.empty? && ps.rest.nil? && ps.posts.empty? && ps.keywords.empty? &&
                    ps.keyword_rest.nil? && ps.block.nil? && n.block.parameters.locals.empty?

  { each: val(n.receiver), var: ps.requireds[0].name.to_s, line: n.message_loc.start_line, body: body(n.block.body) }
end

def bare?(n, name)
  n.is_a?(Prism::CallNode) && n.receiver.nil? && n.name == name && n.arguments.nil? && n.block.nil?
end

# read is a node read or a data bag read: x[k]... on node, node.dig or
# data_bag_item.
def read(n)
  keys = []
  while n.is_a?(Prism::CallNode) && n.name == :[] && n.receiver && n.call_operator.nil? &&
        n.arguments&.arguments&.size == 1 && n.block.nil?
    keys.unshift(val(n.arguments.arguments[0]))
    n = n.receiver
  end
  return { node: keys, dig: false } if bare?(n, :node) && !keys.empty?
  if keys.empty? && n.is_a?(Prism::CallNode) && n.name == :dig && n.call_operator == '.' && bare?(n.receiver, :node) && n.block.nil?
    return { node: args(n), dig: true }
  end
  if n.is_a?(Prism::CallNode) && n.receiver.nil? && n.name == :data_bag_item && n.block.nil?
    return { bag: args(n), path: keys }
  end

  other('call')
end

def body(n)
  case n
  when nil then []
  when Prism::StatementsNode then n.body.map { |s| stmt(s) }
  else [other(n.class)]
  end
end

def test(pred, negated)
  return other(pred.class) unless pred.is_a?(Prism::CallNode) && pred.receiver.nil? && pred.block.nil?

  { func: pred.name.to_s, not: negated, args: args(pred) }
end

def else_branch(e)
  return [] if e.nil?
  return [other(e.class)] unless e.is_a?(Prism::ElseNode)

  [{ test: 'else', body: body(e.statements) }]
end

def stmt(n)
  case n
  when Prism::CallNode then call(n)
  when Prism::IfNode
    return other('ternary or modifier') if n.if_keyword_loc.nil? || n.end_keyword_loc.nil?

    line = n.location.start_line
    branches = []
    while n.is_a?(Prism::IfNode)
      branches << { test: test(n.predicate, false), body: body(n.statements) }
      n = n.subsequent
    end
    { if: line, branches: branches + else_branch(n) }
  when Prism::UnlessNode
    return other('modifier') if n.end_keyword_loc.nil?

    { if: n.location.start_line, branches: [{ test: test(n.predicate, true), body: body(n.statements) }] + else_branch(n.else_clause) }
  when Prism::CaseNode
    whens = n.conditions.map do |w|
      w.is_a?(Prism::WhenNode) ? { test: { when: w.conditions.map { |c| val(c) } }, body: body(w.statements) } : other(w.class)
    end
    { if: n.location.start_line, case: n.predicate ? val(n.predicate) : nil, branches: whens + else_branch(n.else_clause) }
  else other(n.class)
  end
end

def call(n)
  if n.name == :[]= && n.call_operator.nil? && n.block.nil?
    vals = args(n)
    keys = vals[0...-1]
    r = n.receiver
    while r.is_a?(Prism::CallNode) && r.name == :[] && r.call_operator.nil? && r.arguments&.arguments&.size == 1 && r.block.nil?
      keys.unshift(val(r.arguments.arguments[0]))
      r = r.receiver
    end
    if r.is_a?(Prism::CallNode) && LEVELS.include?(r.name) && r.arguments.nil? && r.block.nil?
      return { assign: r.name.to_s, node: false, line: r.location.start_line, path: keys, value: vals[-1] } if r.receiver.nil?
      if r.call_operator == '.' && bare?(r.receiver, :node)
        return { assign: r.name.to_s, node: true, line: r.receiver.location.start_line, path: keys, value: vals[-1] }
      end
    end
    return other('index assignment')
  end
  loop = each(n)
  return loop if loop
  return other('call on a receiver') unless n.receiver.nil?

  c = { call: n.name.to_s, line: n.message_loc.start_line, args: args(n) }
  case n.block
  when nil
  when Prism::BlockNode
    c[:body] = n.block.parameters.nil? ? body(n.block.body) : [other('block parameters')]
  else c[:body] = [other(n.block.class)]
  end
  c
end

# The skeleton of Prism's statements, to hold Ripper's against.
def skel(c)
  if c.key?(:call) then ['call', c[:call], c[:line], c.key?(:body) ? c[:body].map { |s| skel(s) } : nil]
  elsif c.key?(:each) then ['each', c[:line], c[:body].map { |s| skel(s) }]
  elsif c.key?(:assign) then ['assign', c[:line]]
  elsif c.key?(:branches) then ['if', c[:branches].map { |b| b.is_a?(Hash) && b[:body] ? b[:body].map { |s| skel(s) } : ['other'] }]
  else ['other']
  end
end

def first_ident(s)
  return nil unless s.is_a?(Array)
  return s[2][0] if s[0] == :@ident

  s.each do |x|
    l = first_ident(x)
    return l if l
  end
  nil
end

def rstmts(list)
  (list || []).reject { |s| s[0] == :void_stmt }.map { |s| rstmt(s) }
end

def rbranches(e)
  case e&.first
  when nil then []
  when :elsif, :when then [rstmts(e[2])] + rbranches(e[3])
  when :else then [rstmts(e[1])]
  else [['other']]
  end
end

def rstmt(s)
  case s[0]
  when :command, :vcall
    s[1][0] == :@ident ? ['call', s[1][1], s[1][2][0], nil] : ['other']
  when :method_add_arg
    s[1][0] == :fcall && s[1][1][0] == :@ident ? ['call', s[1][1][1], s[1][1][2][0], nil] : ['other']
  when :method_add_block
    blk = s[2]
    c = s[1]
    if c[0] == :call && c[3].is_a?(Array) && c[3][0] == :@ident && c[3][1] == 'each' && blk[0] == :do_block && blk[1]
      return ['each', c[3][2][0], rstmts(blk[2][1])]
    end

    inner = rstmt(s[1])
    return ['other'] unless inner[0] == 'call' && blk[0] == :do_block && blk[1].nil?

    inner[3] = rstmts(blk[2][1])
    inner
  when :assign then s[1][0] == :aref_field ? ['assign', first_ident(s[1])] : ['other']
  when :if, :unless then ['if', [rstmts(s[2])] + rbranches(s[3])]
  when :case then ['if', rbranches(s[2])]
  else ['other']
  end
end

# check is the answer for one file.
def check(src)
  sexp = begin
    Ripper.sexp(src)
  rescue StandardError
    nil
  end
  # Chef loads a file with instance_eval(IO.read(filename), filename, 1),
  # so filename is a local variable in it.
  result = Prism.parse(src, scopes: [[:filename]])
  return { parsed: false } if sexp.nil? || !result.success?

  tree = body(result.value.statements)
  rs = rstmts(sexp[1])
  ps = tree.map { |c| skel(c) }
  { parsed: true, agree: rs == ps, tree: tree, ripper: rs, prism: ps }
end

while (line = $stdin.gets)
  src = ($stdin.read(Integer(line)) || '').force_encoding(Encoding::UTF_8)
  # One line back for every file, whatever goes wrong, so the test never
  # waits on an answer that isn't coming.
  out = begin
    JSON.generate(check(src))
  rescue StandardError => e
    JSON.generate({ error: "#{e.class}: #{e.message}".scrub })
  end
  puts out
end
