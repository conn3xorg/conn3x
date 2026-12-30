# Whether a reference by the host's namevar, not its title, finds it.
class alias::host {
  host { 'h': name => 'c3xalias', ip => '192.0.2.1' }
  notify { 'probe':
    require => Host['c3xalias'],
  }
}
