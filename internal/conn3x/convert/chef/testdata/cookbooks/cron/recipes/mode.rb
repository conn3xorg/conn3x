# cron_d's mode, set as a String and as an Integer, on a host that has
# neither job.

cron_d 'c3x-open' do
  mode '0644'
  command '/usr/bin/true open'
end

cron_d 'c3x-closed' do
  mode 0600
  command '/usr/bin/true closed'
end
