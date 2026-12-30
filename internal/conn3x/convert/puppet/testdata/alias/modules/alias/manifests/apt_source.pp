# Whether a reference by the apt_source's namevar, not its title, finds it.
class alias::apt_source {
  apt::source { 'a': name => 'c3xalias', location => 'https://c3x.invalid/debian', release => 'trixie', repos => 'main' }
  notify { 'probe':
    require => Apt::Source['c3xalias'],
  }
}
