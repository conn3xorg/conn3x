# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# Writes, as JSON, whether the run succeeded, as the second argument says,
# and what is under the directory given, itself included, in path order:
# each path's type, mode, owner and group, and a regular file's SHA-256 or
# a link's target. chef.gen.sh runs it with Cinc's own Ruby after each
# fixture recipe, to record what Cinc left.
require 'digest'
require 'etc'
require 'json'

root, ok = ARGV.fetch(0), ARGV.fetch(1) == 'ok'
paths = File.exist?(root) ? [root] + Dir.glob('**/*', File::FNM_DOTMATCH, base: root).reject { |p| File.basename(p) == '.' }.map { |p| File.join(root, p) } : []
rows = paths.sort.map do |p|
  st = File.lstat(p)
  e = { 'path' => p, 'type' => st.ftype, 'mode' => format('%04o', st.mode & 0o7777),
        'owner' => Etc.getpwuid(st.uid).name, 'group' => Etc.getgrgid(st.gid).name }
  e['sha256'] = Digest::SHA256.file(p).hexdigest if st.file?
  e['target'] = File.readlink(p) if st.symlink?
  "    #{JSON.generate(e)}"
end
puts %({"ok": #{ok}, "written": [\n#{rows.join(",\n")}\n  ]})
