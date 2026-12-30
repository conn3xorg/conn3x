# A % in a command, which cron reads as a newline unless it's escaped.
class jobs::cron_percent {
  cron { 'c3x-percent':
    command => 'date +%s > /dev/null',
  }
}
