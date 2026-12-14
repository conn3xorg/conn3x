# A % in a command, which cron reads as a newline unless it's escaped.
cron_d 'c3x-percent' do
  command 'date +%s > /dev/null'
end
