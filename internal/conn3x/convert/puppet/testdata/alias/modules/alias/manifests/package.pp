# Whether a reference by the package's namevar, not its title, finds it.
class alias::package {
  package { 'p': name => 'c3xalias' }
  notify { 'probe':
    require => Package['c3xalias'],
  }
}
