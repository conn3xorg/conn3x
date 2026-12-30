# Whether a reference by the service's namevar, not its title, finds it.
class alias::service {
  service { 's': name => 'c3xalias' }
  notify { 'probe':
    require => Service['c3xalias'],
  }
}
