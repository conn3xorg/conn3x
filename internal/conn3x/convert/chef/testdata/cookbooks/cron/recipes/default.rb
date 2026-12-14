# Jobs as cron writes them into a user's crontab and cron_d into
# /etc/cron.d, on a host that has none of them.

cron 'c3xjob' do
  minute '5'
  hour '2'
  command '/usr/bin/true --flag'
end

cron 'c3xdaily' do
  time :daily
  user 'nobody'
  command '/usr/bin/true daily'
end

cron_d 'c3x-job' do
  minute 5
  hour '2'
  weekday '1-5'
  command '/usr/bin/true --flag'
end

cron_d 'c3x_daily' do
  predefined_value '@daily'
  user 'nobody'
  command '/usr/bin/true'
end
