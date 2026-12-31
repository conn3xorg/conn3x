# Each item of a literal array runs the lambda once, in order.
class each::basic {
  ['b', 'a'].each |$x| {
    file { "/srv/conn3x-fixture/${x}": content => $x }
  }
}
