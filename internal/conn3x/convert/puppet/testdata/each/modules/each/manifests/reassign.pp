# The lambda assigns a variable the class has already set.
class each::reassign {
  $y = 'outer'
  ['a'].each |$x| {
    $y = 'inner'
    file { "/srv/conn3x-fixture/${x}": content => $y }
  }
}
