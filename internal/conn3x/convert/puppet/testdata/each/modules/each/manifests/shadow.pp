# A parameter may share an outer variable's name, which it hides inside.
class each::shadow {
  $x = 'outer'
  ['a'].each |$x| {
    file { "/srv/conn3x-fixture/${x}": content => $x }
  }
  file { '/srv/conn3x-fixture/after': content => $x }
}
