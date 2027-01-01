# A cron_d and a file on the file's path, which chef.gen.sh converges
# twice: which one's content and mode the file keeps, and whether each
# run writes it again.

cron_d 'c3x-clash' do
  command '/usr/bin/true clash'
end

file '/etc/cron.d/c3x-clash' do
  content "# from the file resource\n"
  mode '0644'
end
