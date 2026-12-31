# A variable the lambda assigns is its own, a new one for each item.
class each::local {
  ['b', 'a'].each |$x| {
    $y = "v-${x}"
    file { "/srv/conn3x-fixture/${x}": content => $y }
  }
}
