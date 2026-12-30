# Whether a reference by the group's namevar, not its title, finds it.
class alias::group {
  group { 'g': name => 'c3xalias' }
  notify { 'probe':
    require => Group['c3xalias'],
  }
}
