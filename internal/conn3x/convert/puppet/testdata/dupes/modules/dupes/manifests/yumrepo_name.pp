class dupes::yumrepo_name {
  yumrepo { 'c3xdupe': ensure => absent }
  yumrepo { 'c3xdupe2': ensure => absent, name => 'c3xdupe' }
}
