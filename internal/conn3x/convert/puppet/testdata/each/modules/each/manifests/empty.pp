# Over an empty array, nothing.
class each::empty {
  [].each |$x| {
    file { "/srv/conn3x-fixture/${x}": content => $x }
  }
  file { '/srv/conn3x-fixture/after': content => 'after' }
}
