# Whether a reference by the user's namevar, not its title, finds it.
class alias::user {
  user { 'u': name => 'c3xalias' }
  notify { 'probe':
    require => User['c3xalias'],
  }
}
