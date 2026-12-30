# Whether a reference by the cron's namevar, not its title, finds it.
class alias::cron {
  cron { 'c': name => 'c3xalias', command => '/bin/true' }
  notify { 'probe':
    require => Cron['c3xalias'],
  }
}
