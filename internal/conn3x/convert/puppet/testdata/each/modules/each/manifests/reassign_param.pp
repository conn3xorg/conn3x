# The lambda assigns its own parameter.
class each::reassign_param {
  ['a'].each |$x| {
    $x = 'b'
    file { "/srv/conn3x-fixture/${x}": content => $x }
  }
}
