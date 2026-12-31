# each called as a function.
class each::func {
  each(['b', 'a']) |$x| {
    file { "/srv/conn3x-fixture/${x}": content => $x }
  }
}
