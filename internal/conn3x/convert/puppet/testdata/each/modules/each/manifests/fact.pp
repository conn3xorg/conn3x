# Over an array built from a fact.
class each::fact {
  [$facts['os']['family'], 'x'].each |$x| {
    file { "/srv/conn3x-fixture/${x}": content => $x }
  }
}
