# Resources that fail with ignore_failure, and one after them.
execute 'fails' do
  command 'echo fails >> /srv/c3x-loops/log; exit 3'
  ignore_failure true
end

execute 'quiet' do
  command 'echo quiet >> /srv/c3x-loops/log; exit 4'
  ignore_failure :quiet
end

file '/srv/c3x-loops/after' do
  content "after\n"
end
