# Jobs as cron writes them into a user's crontab, on a host that has
# none of them.
class jobs::cron {
  cron { 'c3x-job':
    command => '/usr/bin/true --flag',
    minute  => 5,
    hour    => '2',
    weekday => '1-5',
  }
  cron { 'c3x_daily':
    command => '/usr/bin/true daily',
    user    => 'nobody',
    special => 'daily',
  }
  cron { 'c3x-list':
    command => '/usr/bin/true list',
    minute  => ['0', '30'],
  }
}
