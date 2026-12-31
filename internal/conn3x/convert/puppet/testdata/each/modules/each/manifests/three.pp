# each takes at most two parameters.
class each::three {
  ['a'].each |$i, $x, $z| {
    file { "/srv/conn3x-fixture/${x}": content => $x }
  }
}
