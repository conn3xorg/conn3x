# With two parameters, the first is the item's index.
class each::index {
  ['b', 'a'].each |$i, $x| {
    file { "/srv/conn3x-fixture/${x}": content => "${i}" }
  }
}
