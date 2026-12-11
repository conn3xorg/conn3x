# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# The oracle oracle_test.go asks about each file it's sent: whether Ruby's
# parser, Ripper, parses it, and each call without a receiver Ripper sees
# in it, as [name, line, depth], where depth counts the do ... end and
# { } blocks around the call. A file comes on stdin as its length in
# bytes on a line, then the bytes, and gets one JSON line back. Ripper
# only parses; nothing in a file is run.
require 'ripper'
require 'json'

$stdout.sync = true

def calls(node, depth, out)
  return unless node.is_a?(Array)
  if %i[command fcall vcall].include?(node[0]) && node[1].is_a?(Array) && node[1][0] == :@ident
    out << [node[1][1], node[1][2][0], depth]
  end
  inner = %i[do_block brace_block].include?(node[0]) ? depth + 1 : depth
  node.each { |n| calls(n, inner, out) }
end

while (line = $stdin.gets)
  src = ($stdin.read(Integer(line)) || '').force_encoding(Encoding::UTF_8)
  tree = begin
    Ripper.sexp(src)
  rescue StandardError
    nil
  end
  found = []
  calls(tree, 0, found) if tree
  puts JSON.generate({ parsed: !tree.nil?, calls: found })
end
