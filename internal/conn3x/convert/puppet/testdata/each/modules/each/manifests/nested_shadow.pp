# An inner lambda's variable hides the outer one's only inside it.
class each::nested_shadow {
  ['a'].each |$x| {
    $y = 'outer'
    ['b'].each |$z| {
      $y = 'inner'
      file { "/srv/conn3x-fixture/${z}": content => $y }
    }
    file { "/srv/conn3x-fixture/${x}": content => $y }
  }
}
