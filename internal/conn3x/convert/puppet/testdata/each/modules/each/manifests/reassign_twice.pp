# The lambda assigns its own variable twice.
class each::reassign_twice {
  ['a'].each |$x| {
    $y = 'one'
    $y = 'two'
    file { "/srv/conn3x-fixture/${x}": content => $y }
  }
}
