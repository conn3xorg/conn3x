# Typed parameters take items of their type.
class each::typed {
  ['b', 'a'].each |Integer $i, String $x| {
    file { "/srv/conn3x-fixture/${x}": content => "${i}" }
  }
}
