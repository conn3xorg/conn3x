class dupes::cron_cross {
  cron { 'c3xa': ensure => absent, name => 'c3xb', command => '/bin/true' }
  cron { 'c3xc': ensure => absent, name => 'c3xa', command => '/bin/true' }
}
