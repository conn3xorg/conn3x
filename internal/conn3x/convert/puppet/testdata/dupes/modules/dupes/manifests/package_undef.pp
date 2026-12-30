# provider => undef on the first, with a default for the type.
class dupes::package_undef {
  Package { provider => 'gem' }
  package { 'c3xdupe': ensure => absent, provider => undef }
  package { 'c3xdupe-2': ensure => absent, name => 'c3xdupe' }
}
