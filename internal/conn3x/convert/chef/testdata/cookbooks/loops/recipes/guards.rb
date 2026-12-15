# String guards on a resource other than execute or bash. where logs the
# shell, directory and HOME its guard runs with; after's guard sees the
# file the resource above it wrote; the rest skip as their guards say.
file '/srv/c3x-loops/where' do
  content "where\n"
  not_if 'echo "where $0 $(pwd) $HOME" >> /srv/c3x-loops/log; false'
end

file '/srv/c3x-loops/first' do
  content "first\n"
end

file '/srv/c3x-loops/after' do
  content "after\n"
  only_if 'test -e /srv/c3x-loops/first'
end

file '/srv/c3x-loops/not' do
  content "not\n"
  not_if 'true'
end

file '/srv/c3x-loops/only' do
  content "only\n"
  only_if 'false'
end

file '/srv/c3x-loops/mixed' do
  content "mixed\n"
  not_if 'false'
  only_if 'true'
end

file '/srv/c3x-loops/mixed_skip' do
  content "mixed_skip\n"
  not_if 'false'
  only_if 'true'
  only_if 'false'
end

# Which guards Chef runs, and in what order, when one skips.
file '/srv/c3x-loops/order' do
  content "order\n"
  not_if 'echo order_not_if >> /srv/c3x-loops/log; false'
  only_if 'echo order_only_if >> /srv/c3x-loops/log; false'
end

file '/srv/c3x-loops/cwd' do
  content "cwd\n"
  only_if 'test "$(pwd)" = /tmp', cwd: '/tmp'
end
