# Items' resources are found by reference, from outside and from each other.
class each::refs {
  ['b', 'a'].each |$x| {
    file { "/srv/conn3x-fixture/${x}": content => $x, require => File['/srv/conn3x-fixture/z'] }
  }
  file { '/srv/conn3x-fixture/z': content => 'z' }
  File['/srv/conn3x-fixture/a'] -> File['/srv/conn3x-fixture/b']
}
