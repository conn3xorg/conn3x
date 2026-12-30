# Two resources of each type by one name, the second by its name attribute.
class dupes::user {
  user { 'c3xdupe': ensure => present }
  user { 'c3xdupe2': ensure => present, name => 'c3xdupe' }
}
