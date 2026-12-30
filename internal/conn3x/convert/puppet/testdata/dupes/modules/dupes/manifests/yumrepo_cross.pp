class dupes::yumrepo_cross {
  yumrepo { 'c3xa': ensure => absent, name => 'c3xb' }
  yumrepo { 'c3xc': ensure => absent, name => 'c3xa' }
}
