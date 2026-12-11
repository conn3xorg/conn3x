# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# The oracle oracle_test.go asks about each file it's sent: whether Ruby's
# parser, Ripper, parses it; each call without a receiver Ripper sees in
# it; and each name Prism's lexer, which reads on past a syntax error,
# lexes as a name and not as part of a string or comment, with the last
# line Prism lexed, since it stops at some errors. A file comes on
# stdin as its length in bytes on a line, then the bytes, and gets one
# JSON line back. Nothing in a file is run. Needs Ruby 3.3 or later, for
# Prism.
require 'ripper'
require 'prism'
require 'json'

$stdout.sync = true

def calls(node, out)
  return unless node.is_a?(Array)
  if %i[command fcall vcall].include?(node[0]) && node[1].is_a?(Array) && node[1][0] == :@ident
    out << [node[1][1], node[1][2][0]]
  end
  node.each { |n| calls(n, out) }
end

while (line = $stdin.gets)
  src = ($stdin.read(Integer(line)) || '').force_encoding(Encoding::UTF_8)
  tree = begin
    Ripper.sexp(src)
  rescue StandardError
    nil
  end
  found = []
  calls(tree, found) if tree
  toks = Prism.lex(src).value.map(&:first).reject { |tok| tok.type == :EOF }
  names = toks.filter_map do |tok|
    [tok.value, tok.location.start_line] if %i[IDENTIFIER METHOD_NAME].include?(tok.type)
  end
  last = toks.empty? ? 0 : toks.last.location.start_line
  puts JSON.generate({ parsed: !tree.nil?, calls: found, names: names, last: last })
end
