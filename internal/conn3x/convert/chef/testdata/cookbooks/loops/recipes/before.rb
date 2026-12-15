# Each :before notification logs whether the file it's before is there
# yet; each guard logs when Chef checks it. same is made before the run
# with this content, so Chef has nothing to change there.
execute 'pre_new' do
  command 'echo "pre_new $(test -e /srv/c3x-loops/new && echo there || echo absent)" >> /srv/c3x-loops/log'
  action :nothing
end

file '/srv/c3x-loops/new' do
  content "new\n"
  notifies :run, 'execute[pre_new]', :before
end

execute 'pre_same' do
  command 'echo pre_same >> /srv/c3x-loops/log'
  action :nothing
end

file '/srv/c3x-loops/same' do
  content "same\n"
  notifies :run, 'execute[pre_same]', :before
end

execute 'pre_guarded' do
  command 'echo pre_guarded >> /srv/c3x-loops/log'
  action :nothing
end

file '/srv/c3x-loops/guarded' do
  content "guarded\n"
  only_if 'echo guard_guarded >> /srv/c3x-loops/log'
  notifies :run, 'execute[pre_guarded]', :before
end

execute 'pre_skipped' do
  command 'echo pre_skipped >> /srv/c3x-loops/log'
  action :nothing
end

file '/srv/c3x-loops/skipped' do
  content "skipped\n"
  not_if 'echo guard_skipped >> /srv/c3x-loops/log'
  notifies :run, 'execute[pre_skipped]', :before
end
