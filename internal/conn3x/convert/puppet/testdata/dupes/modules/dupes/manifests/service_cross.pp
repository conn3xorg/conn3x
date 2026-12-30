# The second's name is the first's title.
class dupes::service_cross {
  service { 'c3xa': ensure => stopped, name => 'c3xb' }
  service { 'c3xc': ensure => stopped, name => 'c3xa' }
}
