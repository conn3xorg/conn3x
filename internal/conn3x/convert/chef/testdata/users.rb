# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# Writes, as JSON, whether the run succeeded, as the first argument says,
# and each user and group whose name starts with c3x, as the host has it:
# a user's uid, primary group, home and whether it's there (with its mode
# and owner), shell, comment, the password field of /etc/shadow, whether
# that's locked, and its supplementary groups; a group's gid and members.
# A shell that's the one useradd gives by default, which is /bin/sh on
# Debian and /bin/bash on Rocky Linux, is written as "default", and the
# password field without its leading !s, of which Debian writes one and
# Rocky Linux two. chef.gen.sh runs it with Cinc's own Ruby after each
# fixture recipe.
require 'etc'
require 'json'

ok = ARGV.fetch(0) == 'ok'
default_shell = `useradd -D`[/^SHELL=(.*)$/, 1]
shadow = File.readlines('/etc/shadow', chomp: true).to_h { |l| l.split(':', -1).first(2) }
groups = []
Etc.group { |g| groups << g if g.name.start_with?('c3x') }
users = []
Etc.passwd { |u| users << u if u.name.start_with?('c3x') }
out = { 'ok' => ok, 'users' => {}, 'groups' => {} }
users.sort_by(&:name).each do |u|
  pw = shadow.fetch(u.name)
  e = { 'uid' => u.uid, 'group' => Etc.getgrgid(u.gid).name, 'home' => u.dir, 'home_mode' => nil }
  if File.directory?(u.dir)
    st = File.lstat(u.dir)
    e['home_mode'] = format('%04o', st.mode & 0o7777)
    e['home_owner'] = "#{Etc.getpwuid(st.uid).name}:#{Etc.getgrgid(st.gid).name}"
  end
  e['shell'] = u.shell == default_shell ? 'default' : u.shell
  e['comment'] = u.gecos
  e['locked'] = pw.start_with?('!')
  e['password'] = pw.sub(/\A!+/, '')
  e['groups'] = groups.select { |g| g.mem.include?(u.name) }.map(&:name).sort
  out['users'][u.name] = e
end
groups.sort_by(&:name).each do |g|
  out['groups'][g.name] = { 'gid' => g.gid, 'members' => g.mem.sort }
end
puts JSON.generate(out)
