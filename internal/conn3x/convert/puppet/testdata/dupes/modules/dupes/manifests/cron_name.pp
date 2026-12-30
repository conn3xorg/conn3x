class dupes::cron_name {
  cron { 'c3xdupe': ensure => absent, command => '/bin/true' }
  cron { 'c3xdupe2': ensure => absent, name => 'c3xdupe', command => '/bin/true' }
}
