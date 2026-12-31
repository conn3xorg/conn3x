# A lambda parameter with a default.
class each::default_param {
  ['a'].each |$x, $y = 'd'| {
    file { "/srv/conn3x-fixture/${x}": content => $y }
  }
}
