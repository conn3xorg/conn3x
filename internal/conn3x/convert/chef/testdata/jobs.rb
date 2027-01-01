# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
#
# Writes, as JSON, whether the run succeeded, as the second argument says,
# and what it left for the record the first argument names:
#
#   cron: the crontabs of root and nobody, and each file in /etc/cron.d
#     whose name starts with c3x, with its mode, line by line.
#     With a third argument, a JSON array of the lines each run changed,
#     as "updated".
#   apt: each file in /etc/apt/sources.list.d whose name starts with c3x,
#     line by line, and each in /etc/apt/keyrings, with the fingerprint of
#     the key it holds; the fingerprint of the cookbook's files/default/
#     c3x.asc; and the error apt-get update gave, the third argument, with
#     a deb822 source for the same URI and suite, signed by that key at
#     another path, beside them.
#   yum: each file in /etc/yum.repos.d whose name starts with c3x, line by
#     line, and the files in /etc/pki/rpm-gpg whose name starts with c3x.
#   checkout: the refs of /srv/conn3x-git/src.git and the one its HEAD is
#     on, and for each checkout in /srv/c3x, the ref HEAD is on, or "detached", the commit, whether it's
#     shallow and how many commits HEAD has.
#
# chef.gen.sh runs it with Cinc's own Ruby after each fixture recipe.
require 'json'
require 'open3'

mode, ok = ARGV.fetch(0), ARGV.fetch(1) == 'ok'
out = { 'ok' => ok }

def lines(path) = File.readlines(path, chomp: true)

def mode_of(path) = format('%04o', File.stat(path).mode & 0o7777)

def files(glob) = Dir.glob(glob).sort.to_h { |p| [p, lines(p)] }

def fingerprint(path)
  o, = Open3.capture2('gpg', '--show-keys', '--with-colons', path, err: File::NULL)
  o[/^fpr:+([0-9A-F]+):/, 1]
end

def git(dir, *args)
  o, st = Open3.capture2('git', '-C', dir, *args, err: File::NULL)
  st.success? ? o.chomp : nil
end

case mode
when 'cron'
  out['crontabs'] = %w[root nobody].to_h do |u|
    o, st = Open3.capture2('crontab', '-l', '-u', u, err: File::NULL)
    [u, st.success? ? o.lines(chomp: true) : nil]
  end
  out['files'] = Dir.glob('/etc/cron.d/c3x*').sort.to_h { |p| [p, { 'mode' => mode_of(p), 'lines' => lines(p) }] }
  out['updated'] = JSON.parse(ARGV[2]) if ARGV[2]
when 'apt'
  out['files'] = files('/etc/apt/sources.list.d/c3x*')
  out['keyrings'] = Dir.glob('/etc/apt/keyrings/c3x*').sort.to_h { |p| [p, { 'size' => File.size(p), 'fingerprint' => fingerprint(p) }] }
  out['key'] = fingerprint(File.join(__dir__, 'cookbooks/repos/files/default/c3x.asc'))
  out['conflict'] = ARGV.fetch(2)
when 'yum'
  out['files'] = files('/etc/yum.repos.d/c3x*')
  out['keys'] = Dir.glob('/etc/pki/rpm-gpg/c3x*').sort
when 'checkout'
  src = '/srv/conn3x-git/src.git'
  out['source_head'] = git(src, 'symbolic-ref', 'HEAD')
  out['source'] = git(src, 'for-each-ref', '--format=%(refname) %(objectname)').lines(chomp: true).to_h(&:split)
  out['checkouts'] = Dir.glob('/srv/c3x/**/.git').sort.to_h do |g|
    d = File.dirname(g)
    [d, { 'head' => git(d, 'symbolic-ref', '-q', 'HEAD') || 'detached', 'commit' => git(d, 'rev-parse', 'HEAD'),
          'shallow' => File.exist?(File.join(g, 'shallow')), 'commits' => git(d, 'rev-list', '--count', 'HEAD').to_i }]
  end
else
  abort "usage: ruby jobs.rb cron|apt|yum|checkout ok|failed [conflict|updated]"
end
puts JSON.generate(out)
