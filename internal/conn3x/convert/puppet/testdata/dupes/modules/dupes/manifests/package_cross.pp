# The second's name is the first's title.
class dupes::package_cross {
  package { 'c3xa': ensure => absent, name => 'c3xb' }
  package { 'c3xc': ensure => absent, name => 'c3xa' }
}
