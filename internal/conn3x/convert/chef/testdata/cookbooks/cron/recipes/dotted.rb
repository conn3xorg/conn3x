# A cron_d name with a dot, which cron skips in /etc/cron.d.
cron_d 'c3x.dotted' do
  command '/usr/bin/true'
end
