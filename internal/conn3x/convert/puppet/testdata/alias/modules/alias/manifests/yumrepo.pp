# Whether a reference by the yumrepo's namevar, not its title, finds it.
class alias::yumrepo {
  yumrepo { 'y': name => 'c3xalias', baseurl => 'https://c3x.invalid/el' }
  notify { 'probe':
    require => Yumrepo['c3xalias'],
  }
}
